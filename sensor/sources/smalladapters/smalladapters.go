// Package smalladapters bundles the long-tail source adapters that
// share a simple JSON/JSONL shape: Continue, Amp, LM Studio, Qwen Code.
// Each is a thin parser over its documented store; prompt-secret
// scanning applies wherever user text exists.
package smalladapters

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

// ── Continue (~/.continue/sessions/<uuid>.json) ────────────────────────

type Continue struct{}

func (Continue) Slug() string   { return "continue" }
func (Continue) Discover() bool { return paths.Resolve("continue.sessions") != "" }

func (Continue) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dir := paths.Resolve("continue.sessions")
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	var out []contract.Session
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".json") && !strings.HasSuffix(e.Name(), ".json.zst")) ||
			e.Name() == "sessions.json" || e.Name() == "sessions.json.zst" {
			continue
		}
		fp := filepath.Join(dir, e.Name())
		if sources.FileMTimeMS(fp) < opts.SinceMillis {
			continue
		}
		data, err := sources.ReadFileBounded(fp, 16*1024*1024)
		if err != nil {
			continue
		}
		var doc struct {
			SessionID      string `json:"sessionId"`
			ChatModelTitle string `json:"chatModelTitle"`
			History        []struct {
				Message struct {
					Role    string `json:"role"`
					Content any    `json:"content"`
				} `json:"message"`
			} `json:"history"`
			Usage struct {
				PromptTokens     int64 `json:"promptTokens"`
				CompletionTokens int64 `json:"completionTokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(data, &doc) != nil || len(doc.History) == 0 {
			continue
		}
		extID := doc.SessionID
		if extID == "" {
			extID = strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".zst"), ".json")
		}
		mtime := sources.FileMTimeMS(fp)
		sess := contract.Session{
			SessionID:         sources.SessionID("continue", extID),
			ExternalSessionID: redact.Cap(extID, 200),
			Attribution:       opts.Attribution,
			StartedAt:         time.UnixMilli(mtime).UTC().Format(time.RFC3339),
			EndedAt:           time.UnixMilli(mtime).UTC().Format(time.RFC3339),
			Turns: []contract.Turn{{
				TurnID: "rollup", TS: time.UnixMilli(mtime).UTC().Format(time.RFC3339),
				ModelSlug: doc.ChatModelTitle, InputTokens: doc.Usage.PromptTokens, OutputTokens: doc.Usage.CompletionTokens,
			}},
			Actions: []contract.ActionEvent{},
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
	return out, nil
}

// ── Amp (~/.local/share/amp/threads/T-*.json) ──────────────────────────

type Amp struct{}

func (Amp) Slug() string   { return "amp" }
func (Amp) Discover() bool { return paths.Resolve("amp.threads") != "" }

func (Amp) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dir := paths.Resolve("amp.threads")
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	var out []contract.Session
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "T-") ||
			(!strings.HasSuffix(e.Name(), ".json") && !strings.HasSuffix(e.Name(), ".json.zst")) {
			continue
		}
		fp := filepath.Join(dir, e.Name())
		if sources.FileMTimeMS(fp) < opts.SinceMillis {
			continue
		}
		data, err := sources.ReadFileBounded(fp, 16*1024*1024)
		if err != nil {
			continue
		}
		var doc struct {
			ID       string `json:"id"`
			Created  int64  `json:"created"`
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
				Usage   struct {
					InputTokens  int64 `json:"inputTokens"`
					OutputTokens int64 `json:"outputTokens"`
				} `json:"usage"`
			} `json:"messages"`
		}
		if json.Unmarshal(data, &doc) != nil || len(doc.Messages) == 0 {
			continue
		}
		extID := doc.ID
		if extID == "" {
			extID = strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".zst"), ".json")
		}
		mtime := sources.FileMTimeMS(fp)
		created := doc.Created
		if created == 0 {
			created = mtime
		}
		sess := contract.Session{
			SessionID:         sources.SessionID("amp", extID),
			ExternalSessionID: redact.Cap(extID, 200),
			Attribution:       opts.Attribution,
			StartedAt:         time.UnixMilli(created).UTC().Format(time.RFC3339),
			EndedAt:           time.UnixMilli(mtime).UTC().Format(time.RFC3339),
			Turns:             []contract.Turn{},
			Actions:           []contract.ActionEvent{},
		}
		prompts := sources.NewPromptScanner()
		for i, m := range doc.Messages {
			if m.Role == "user" {
				prompts.ScanText(sources.ContentText(m.Content))
			}
			if m.Usage.InputTokens > 0 || m.Usage.OutputTokens > 0 {
				sess.Turns = append(sess.Turns, contract.Turn{
					TurnID: redact.Cap(extID+":"+itoa(i), 200), TS: time.UnixMilli(mtime).UTC().Format(time.RFC3339),
					InputTokens: m.Usage.InputTokens, OutputTokens: m.Usage.OutputTokens,
				})
			}
		}
		if len(sess.Turns) == 0 {
			sess.Turns = append(sess.Turns, contract.Turn{TurnID: "shell", TS: time.UnixMilli(mtime).UTC().Format(time.RFC3339)})
		}
		sess.PromptSecrets = prompts.Hits()
		out = append(out, sess)
	}
	return out, nil
}

// ── LM Studio (~/.lmstudio/conversations/*.json) ───────────────────────

type LMStudio struct{}

func (LMStudio) Slug() string   { return "lmstudio" }
func (LMStudio) Discover() bool { return paths.Resolve("lmstudio.conversations") != "" }

func (LMStudio) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	dir := paths.Resolve("lmstudio.conversations")
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	var out []contract.Session
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".json") && !strings.HasSuffix(e.Name(), ".json.zst")) {
			continue
		}
		fp := filepath.Join(dir, e.Name())
		if sources.FileMTimeMS(fp) < opts.SinceMillis {
			continue
		}
		data, err := sources.ReadFileBounded(fp, 16*1024*1024)
		if err != nil {
			continue
		}
		var doc struct {
			ID       string `json:"id"`
			Created  int64  `json:"createdAt"`
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		if json.Unmarshal(data, &doc) != nil || len(doc.Messages) == 0 {
			continue
		}
		extID := doc.ID
		if extID == "" {
			extID = strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".zst"), ".json")
		}
		mtime := sources.FileMTimeMS(fp)
		sess := contract.Session{
			SessionID:         sources.SessionID("lmstudio", extID),
			ExternalSessionID: redact.Cap(extID, 200),
			Attribution:       opts.Attribution,
			StartedAt:         time.UnixMilli(mtime).UTC().Format(time.RFC3339),
			EndedAt:           time.UnixMilli(mtime).UTC().Format(time.RFC3339),
			Turns:             []contract.Turn{{TurnID: "shell", TS: time.UnixMilli(mtime).UTC().Format(time.RFC3339)}},
			Actions:           []contract.ActionEvent{},
			Tags:              []string{"local-model"},
		}
		prompts := sources.NewPromptScanner()
		for _, m := range doc.Messages {
			if m.Role == "user" {
				prompts.ScanText(sources.ContentText(m.Content))
			}
		}
		sess.PromptSecrets = prompts.Hits()
		out = append(out, sess)
	}
	return out, nil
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
