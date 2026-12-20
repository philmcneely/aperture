// Package vscode reads Copilot Chat sessions from VS Code-family
// editors (Code, Insiders, VSCodium; remote-SSH server dirs too).
//
// Two on-disk formats:
//   - .json  (pre-1.109): snapshot {sessionId, creationDate, requests}
//   - .jsonl (1.109+): append-only CRDT op log {kind, k?, v}:
//     kind 0 = root value, 1 = set at key-path, 2 = push, 3 = delete.
//     Replaying ops reconstructs the snapshot shape; .jsonl wins when
//     both exist for one uuid.
//
// No reliable token data locally — sessions are shells (counts/timing/
// models); prompt-secret scanning applies to request text.
package vscode

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const slug = "vscode"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool { return len(paths.ResolveAll("vscode.workspaceStorage")) > 0 }

type chatRequest struct {
	Message   any    `json:"message"`
	Timestamp int64  `json:"timestamp"`
	ModelID   string `json:"modelId"`
}

type chatDoc struct {
	SessionID       string        `json:"sessionId"`
	CreationDate    int64         `json:"creationDate"`
	LastMessageDate int64         `json:"lastMessageDate"`
	Requests        []chatRequest `json:"requests"`
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var files []string
	for _, root := range paths.ResolveAll("vscode.workspaceStorage") {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, ws := range entries {
			if !ws.IsDir() {
				continue
			}
			chatDir := filepath.Join(root, ws.Name(), "chatSessions")
			fs, _ := os.ReadDir(chatDir)
			for _, f := range fs {
				if !f.IsDir() && isChatFile(f.Name()) {
					files = append(files, filepath.Join(chatDir, f.Name()))
				}
			}
		}
	}
	// Empty-window chats.
	for _, editor := range []string{"Code", "Code - Insiders", "VSCodium"} {
		root := paths.ExpandFor("{appsup}/"+editor+"/User/globalStorage/emptyWindowChatSessions", paths.CurrentOS())
		fs, _ := os.ReadDir(root)
		for _, f := range fs {
			if !f.IsDir() && isChatFile(f.Name()) {
				files = append(files, filepath.Join(root, f.Name()))
			}
		}
	}
	// .jsonl wins over .json for the same uuid.
	byBase := map[string]string{}
	for _, fp := range files {
		base := strings.TrimSuffix(strings.TrimSuffix(fp, ".zst"), filepath.Ext(strings.TrimSuffix(fp, ".zst")))
		if prev, ok := byBase[base]; ok && isJSONLArtifact(prev) && !isJSONLArtifact(fp) {
			continue
		}
		byBase[base] = fp
	}

	var out []contract.Session
	for _, fp := range byBase {
		if sources.FileMTimeMS(fp) < opts.SinceMillis {
			continue
		}
		doc := parseChat(fp)
		if doc == nil || len(doc.Requests) == 0 {
			continue
		}
		extID := doc.SessionID
		if extID == "" {
			extID = strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
		}
		created := doc.CreationDate
		if created == 0 && len(doc.Requests) > 0 {
			created = doc.Requests[0].Timestamp
		}
		ended := doc.LastMessageDate
		if ended == 0 {
			ended = doc.Requests[len(doc.Requests)-1].Timestamp
		}
		if created == 0 {
			created = sources.FileMTimeMS(fp)
			ended = created
		}
		sess := contract.Session{
			SessionID:         sources.SessionID(slug, extID),
			ExternalSessionID: redact.Cap(extID, 200),
			Attribution:       opts.Attribution,
			StartedAt:         time.UnixMilli(created).UTC().Format(time.RFC3339),
			EndedAt:           time.UnixMilli(ended).UTC().Format(time.RFC3339),
			Turns:             []contract.Turn{},
			Actions:           []contract.ActionEvent{},
		}
		prompts := sources.NewPromptScanner()
		for i, r := range doc.Requests {
			text := requestText(r.Message)
			prompts.ScanText(text)
			ts := r.Timestamp
			if ts == 0 {
				ts = ended
			}
			sess.Turns = append(sess.Turns, contract.Turn{
				TurnID:    redact.Cap(extID+":"+itoa(i), 200),
				TS:        time.UnixMilli(ts).UTC().Format(time.RFC3339),
				ModelSlug: r.ModelID,
			})
			if len(sess.Turns) >= 2000 {
				break
			}
		}
		sess.PromptSecrets = prompts.Hits()
		out = append(out, sess)
		if len(out) >= 500 {
			break
		}
	}
	return out, nil
}

func isChatFile(name string) bool {
	return strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".jsonl") ||
		strings.HasSuffix(name, ".json.zst") || strings.HasSuffix(name, ".jsonl.zst")
}

func isJSONLArtifact(name string) bool {
	return strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".jsonl.zst")
}

func parseChat(fp string) *chatDoc {
	data, err := sources.ReadFileBounded(fp, 16*1024*1024)
	if err != nil {
		return nil
	}
	if isJSONLArtifact(fp) {
		return replayOps(data)
	}
	var doc chatDoc
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	return &doc
}

// replayOps reconstructs the snapshot from the CRDT op log.
func replayOps(data []byte) *chatDoc {
	var root any
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var op struct {
			Kind int             `json:"kind"`
			K    []any           `json:"k"`
			V    json.RawMessage `json:"v"`
		}
		if json.Unmarshal([]byte(line), &op) != nil {
			continue
		}
		var v any
		if len(op.V) > 0 {
			_ = json.Unmarshal(op.V, &v)
		}
		switch op.Kind {
		case 0:
			root = v
		case 1:
			root = setAtPath(root, op.K, v)
		case 2:
			root = pushAtPath(root, op.K, v)
		case 3:
			root = deleteAtPath(root, op.K)
		}
	}
	if root == nil {
		return nil
	}
	raw, err := json.Marshal(root)
	if err != nil {
		return nil
	}
	var doc chatDoc
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	return &doc
}

func setAtPath(root any, k []any, v any) any {
	if len(k) == 0 {
		return v
	}
	root = ensureContainer(root, k[0])
	switch c := root.(type) {
	case map[string]any:
		key, _ := k[0].(string)
		c[key] = setAtPath(c[key], k[1:], v)
	case []any:
		idx := intOf(k[0])
		for len(c) <= idx {
			c = append(c, nil)
		}
		c[idx] = setAtPath(c[idx], k[1:], v)
		return c
	}
	return root
}

func pushAtPath(root any, k []any, v any) any {
	if len(k) == 0 {
		if arr, ok := root.([]any); ok {
			if vs, ok := v.([]any); ok {
				return append(arr, vs...)
			}
			return append(arr, v)
		}
		return root
	}
	root = ensureContainer(root, k[0])
	switch c := root.(type) {
	case map[string]any:
		key, _ := k[0].(string)
		c[key] = pushAtPath(c[key], k[1:], v)
	case []any:
		idx := intOf(k[0])
		for len(c) <= idx {
			c = append(c, nil)
		}
		c[idx] = pushAtPath(c[idx], k[1:], v)
		return c
	}
	return root
}

func deleteAtPath(root any, k []any) any {
	if len(k) == 0 {
		return nil
	}
	switch c := root.(type) {
	case map[string]any:
		key, _ := k[0].(string)
		if len(k) == 1 {
			delete(c, key)
		} else {
			c[key] = deleteAtPath(c[key], k[1:])
		}
	case []any:
		idx := intOf(k[0])
		if idx < len(c) {
			if len(k) == 1 {
				c[idx] = nil
			} else {
				c[idx] = deleteAtPath(c[idx], k[1:])
			}
		}
	}
	return root
}

func ensureContainer(existing any, nextKey any) any {
	if _, numeric := nextKey.(float64); numeric {
		if arr, ok := existing.([]any); ok {
			return arr
		}
		return []any{}
	}
	if m, ok := existing.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func intOf(v any) int {
	if f, ok := v.(float64); ok && f >= 0 {
		return int(f)
	}
	return 0
}

func requestText(message any) string {
	switch v := message.(type) {
	case string:
		return v
	case map[string]any:
		if s, ok := v["text"].(string); ok {
			return s
		}
	}
	return ""
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
