// Package finaladapters completes the coverage plan: Qwen Code,
// Kiro, OpenHands. Same conventions: read-only, bounded, prompt-secret
// scanning on user text, degrade-with-skip on malformed data.
package finaladapters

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

// ── Qwen Code (~/.qwen/projects/<id>/chats/*.jsonl, legacy tmp/) ───────

type Qwen struct{}

func (Qwen) Slug() string { return "qwen-code" }
func (Qwen) Discover() bool {
	return paths.Resolve("qwen-code.chats") != ""
}

func (Qwen) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var files []string
	for _, root := range paths.ResolveAll("qwen-code.chats") {
		files = append(files, sources.WalkJSONL(root, false, 1000)...)
	}
	bySession := map[string]*contract.Session{}
	promptsBySession := map[string]*sources.PromptScanner{}
	var order []string

	for _, fp := range files {
		if sources.FileMTimeMS(fp) < opts.SinceMillis {
			continue
		}
		_ = sources.EachLineWithDiagnostics(fp, opts.Diagnostics, func(m map[string]any) bool {
			sid := sources.Str(m, "sessionId")
			if sid == "" {
				return true
			}
			sess, ok := bySession[sid]
			if !ok {
				sess = &contract.Session{
					SessionID:         sources.SessionID("qwen-code", sid),
					ExternalSessionID: redact.Cap(sid, 200),
					Attribution:       opts.Attribution,
					GitBranch:         redact.Cap(sources.Str(m, "gitBranch"), 250),
					Turns:             []contract.Turn{},
					Actions:           []contract.ActionEvent{},
				}
				bySession[sid] = sess
				promptsBySession[sid] = sources.NewPromptScanner()
				order = append(order, sid)
			}
			ts := sources.NormalizeTS(m["timestamp"])
			if ts != "" {
				if sess.StartedAt == "" {
					sess.StartedAt = ts
				}
				sess.EndedAt = ts
			}
			msg := sources.Sub(m, "message")
			switch sources.Str(m, "type") {
			case "user":
				if msg != nil {
					promptsBySession[sid].ScanText(partsText(msg["parts"]))
				}
			case "assistant":
				usage := sources.Sub(m, "usageMetadata")
				if usage == nil {
					return true
				}
				in := sources.Num(usage, "promptTokenCount")
				cached := sources.Num(usage, "cachedContentTokenCount")
				if in >= cached {
					in -= cached
				}
				out := sources.Num(usage, "candidatesTokenCount") + sources.Num(usage, "thoughtsTokenCount")
				sess.Turns = append(sess.Turns, contract.Turn{
					TurnID:          redact.Cap(sources.Str(m, "uuid"), 200),
					TS:              ts,
					ModelSlug:       sources.Str(m, "model"),
					InputTokens:     in,
					OutputTokens:    out,
					CacheReadTokens: cached,
				})
			}
			return true
		})
	}
	var out []contract.Session
	for _, sid := range order {
		sess := bySession[sid]
		if len(sess.Turns) == 0 || sess.StartedAt == "" {
			continue
		}
		sess.PromptSecrets = promptsBySession[sid].Hits()
		out = append(out, *sess)
	}
	return out, nil
}

// partsText flattens genai parts [{text}] for prompt scanning.
func partsText(parts any) string {
	arr, ok := parts.([]any)
	if !ok {
		return ""
	}
	var b strings.Builder
	for _, p := range arr {
		if m, ok := p.(map[string]any); ok {
			if s, ok := m["text"].(string); ok {
				b.WriteString(s)
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

// ── Kiro (globalStorage/kiro.kiroagent/workspace-sessions) ─────────────

type Kiro struct{}

func (Kiro) Slug() string   { return "kiro" }
func (Kiro) Discover() bool { return paths.Resolve("kiro.sessions") != "" }

func (Kiro) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	malformed, unreadable := 0, 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-session-json", malformed, "kiro session JSON skipped")
		opts.Diagnostics.AddCount("unreadable-file", unreadable, "kiro session file skipped")
	}()
	for _, root := range paths.ResolveAll("kiro.sessions") {
		wsDirs, err := os.ReadDir(root)
		if err != nil {
			unreadable++
			continue
		}
		for _, ws := range wsDirs {
			if !ws.IsDir() {
				continue
			}
			files, _ := os.ReadDir(filepath.Join(root, ws.Name()))
			for _, f := range files {
				if f.IsDir() || (!strings.HasSuffix(f.Name(), ".json") && !strings.HasSuffix(f.Name(), ".json.zst")) ||
					f.Name() == "sessions.json" || f.Name() == "sessions.json.zst" {
					continue
				}
				fp := filepath.Join(root, ws.Name(), f.Name())
				if sources.FileMTimeMS(fp) < opts.SinceMillis {
					continue
				}
				data, err := sources.ReadFileBounded(fp, 16*1024*1024)
				if err != nil {
					unreadable++
					continue
				}
				var doc struct {
					SessionID     string `json:"sessionId"`
					SelectedModel string `json:"selectedModel"`
					History       []struct {
						Message struct {
							Role    string `json:"role"`
							Content any    `json:"content"`
						} `json:"message"`
					} `json:"history"`
				}
				if json.Unmarshal(data, &doc) != nil || len(doc.History) == 0 {
					malformed++
					continue
				}
				extID := doc.SessionID
				if extID == "" {
					extID = strings.TrimSuffix(strings.TrimSuffix(f.Name(), ".zst"), ".json")
				}
				mtime := sources.FileMTimeMS(fp)
				sess := contract.Session{
					SessionID:         sources.SessionID("kiro", extID),
					ExternalSessionID: redact.Cap(extID, 200),
					Attribution:       opts.Attribution,
					StartedAt:         time.UnixMilli(mtime).UTC().Format(time.RFC3339),
					EndedAt:           time.UnixMilli(mtime).UTC().Format(time.RFC3339),
					Turns:             []contract.Turn{{TurnID: "shell", TS: time.UnixMilli(mtime).UTC().Format(time.RFC3339), ModelSlug: doc.SelectedModel}},
					Actions:           []contract.ActionEvent{},
				}
				prompts := sources.NewPromptScanner()
				for _, h := range doc.History {
					if h.Message.Role == "user" {
						prompts.ScanText(sources.ContentText(h.Message.Content))
					}
				}
				sess.PromptSecrets = prompts.Hits()
				out = append(out, sess)
			}
		}
	}
	return out, nil
}

// ── OpenHands (~/.openhands/conversations/<id>/events/*.json) ──────────

type OpenHands struct{}

func (OpenHands) Slug() string   { return "openhands" }
func (OpenHands) Discover() bool { return paths.Resolve("openhands.conversations") != "" }

func (OpenHands) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	root := paths.Resolve("openhands.conversations")
	if root == "" {
		return nil, nil
	}
	convs, err := os.ReadDir(root)
	if err != nil {
		return nil, nil
	}
	var out []contract.Session
	for _, conv := range convs {
		if !conv.IsDir() {
			continue
		}
		evDir := filepath.Join(root, conv.Name(), "events")
		events, err := os.ReadDir(evDir)
		if err != nil {
			continue
		}
		sess := &contract.Session{
			SessionID:         sources.SessionID("openhands", conv.Name()),
			ExternalSessionID: redact.Cap(conv.Name(), 200),
			Attribution:       opts.Attribution,
			Turns:             []contract.Turn{},
			Actions:           []contract.ActionEvent{},
		}
		prompts := sources.NewPromptScanner()
		var first, last int64
		malformed, unreadable := 0, 0
		for _, ev := range events {
			if ev.IsDir() || (!strings.HasSuffix(ev.Name(), ".json") && !strings.HasSuffix(ev.Name(), ".json.zst")) {
				continue
			}
			data, err := sources.ReadFileBounded(filepath.Join(evDir, ev.Name()), 4*1024*1024)
			if err != nil {
				unreadable++
				continue
			}
			var e struct {
				Kind       string `json:"kind"`
				Action     string `json:"action"`
				Source     string `json:"source"`
				Timestamp  string `json:"timestamp"`
				LLMMessage struct {
					Role    string `json:"role"`
					Content any    `json:"content"`
				} `json:"llm_message"`
				Args struct {
					Content string `json:"content"`
				} `json:"args"`
			}
			if json.Unmarshal(data, &e) != nil {
				malformed++
				continue
			}
			if ts := sources.NormalizeTS(e.Timestamp); ts != "" {
				if t, err := time.Parse(time.RFC3339, ts); err == nil {
					ms := t.UnixMilli()
					if first == 0 || ms < first {
						first = ms
					}
					if ms > last {
						last = ms
					}
				}
			}
			isMsg := e.Kind == "MessageEvent" || e.Action == "message"
			if !isMsg {
				continue
			}
			src := e.Source
			if src == "" {
				src = e.LLMMessage.Role
			}
			if src == "user" {
				text := sources.ContentText(e.LLMMessage.Content)
				if text == "" {
					text = e.Args.Content
				}
				prompts.ScanText(text)
			}
		}
		opts.Diagnostics.AddCount("malformed-event-json", malformed, "openhands event JSON skipped")
		opts.Diagnostics.AddCount("unreadable-file", unreadable, "openhands event file skipped")
		if first == 0 {
			continue
		}
		sess.StartedAt = time.UnixMilli(first).UTC().Format(time.RFC3339)
		sess.EndedAt = time.UnixMilli(last).UTC().Format(time.RFC3339)
		sess.Turns = append(sess.Turns, contract.Turn{TurnID: "shell", TS: sess.EndedAt})
		sess.PromptSecrets = prompts.Hits()
		out = append(out, *sess)
	}
	return out, nil
}
