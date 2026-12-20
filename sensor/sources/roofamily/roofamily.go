// Package roofamily reads Cline/Roo/Kilo/Zoo task stores — one parser,
// distinct tool slugs per product. Shared layout: tasks/<id>/
// ui_messages.json, an array of {ts, type, text, tokensIn, tokensOut,
// cacheReads, cacheWrites}. type ask/user → user turn (prompt-secret
// scan applies); say/assistant → agent turn; token-bearing messages
// become turns. Tool calls appear as ask=tool / say=command lines.
package roofamily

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

// Spec maps a product to its registry bundles.
type Spec struct {
	Slug    string
	Bundles []string
}

var specs = []Spec{
	{"cline", []string{"cline-ext.tasks"}},
	{"roo", []string{"roo-ext.tasks"}},
	{"cline-standalone", []string{"cline-standalone.tasks"}},
	{"kilo", []string{"kilo-ext.tasks"}},
}

type uiMsg struct {
	Ts          int64  `json:"ts"`
	Type        string `json:"type"`
	Say         string `json:"say"`
	Ask         string `json:"ask"`
	Text        string `json:"text"`
	TokensIn    int64  `json:"tokensIn"`
	TokensOut   int64  `json:"tokensOut"`
	CacheReads  int64  `json:"cacheReads"`
	CacheWrites int64  `json:"cacheWrites"`
}

// Adapter scans all family products; each emits its own tool slug.
type Adapter struct{}

func (Adapter) Slug() string { return "roo-family" }

func (Adapter) Discover() bool {
	for _, s := range specs {
		for _, b := range s.Bundles {
			if len(paths.ResolveAll(b)) > 0 {
				return true
			}
		}
	}
	return false
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	malformed := 0
	defer func() {
		opts.Diagnostics.AddCount("malformed-task-json", malformed, "task message stores skipped")
	}()
	for _, spec := range specs {
		attr := opts.Attribution
		attr.ToolSlug = spec.Slug
		attr.AgentID = spec.Slug + ":default"
		for _, bundle := range spec.Bundles {
			for _, tasksDir := range paths.ResolveAll(bundle) {
				entries, err := os.ReadDir(tasksDir)
				if err != nil {
					continue
				}
				for _, task := range entries {
					if !task.IsDir() {
						continue
					}
					fp := filepath.Join(tasksDir, task.Name(), "ui_messages.json")
					if _, err := os.Stat(fp); err != nil {
						fp = filepath.Join(tasksDir, task.Name(), "ui_messages.json.zst")
						if _, zerr := os.Stat(fp); zerr != nil {
							continue
						}
					}
					if sources.FileMTimeMS(fp) < opts.SinceMillis {
						continue
					}
					sess, bad := parseTask(fp, task.Name(), spec.Slug, attr)
					if bad {
						malformed++
					}
					if sess != nil {
						out = append(out, *sess)
					}
					if len(out) >= 500 {
						return out, nil
					}
				}
			}
		}
	}
	return out, nil
}

func parseTask(fp, taskID, toolSlug string, attr contract.Attribution) (*contract.Session, bool) {
	data, err := sources.ReadFileBounded(fp, 16*1024*1024)
	if err != nil {
		return nil, true
	}
	var msgs []uiMsg
	if json.Unmarshal(data, &msgs) != nil || len(msgs) == 0 {
		return nil, true
	}
	var started, ended int64
	sess := &contract.Session{
		ExternalSessionID: redact.Cap(taskID, 200),
		Attribution:       attr,
		Turns:             []contract.Turn{},
		Actions:           []contract.ActionEvent{},
	}
	sess.SessionID = sources.SessionID(toolSlug, taskID)
	prompts := sources.NewPromptScanner()
	seq := 0
	for i, m := range msgs {
		if m.Ts > 0 {
			if started == 0 || m.Ts < started {
				started = m.Ts
			}
			if m.Ts > ended {
				ended = m.Ts
			}
		}
		kind := strings.ToLower(m.Type)
		isUser := kind == "ask" || kind == "user" || kind == "user_message" || kind == "request"
		if isUser && m.Ask != "tool" && m.Ask != "command" {
			prompts.ScanText(m.Text)
		}
		// Tool/command lines become action events.
		if m.Ask == "tool" || m.Ask == "command" || m.Say == "command" {
			if seq < 5000 && m.Text != "" {
				name := "Bash"
				if m.Ask == "tool" {
					name = "tool"
				}
				kindA, class, input, signals := sources.Classify(name, m.Text)
				ts := m.Ts
				if ts == 0 {
					ts = ended
				}
				sess.Actions = append(sess.Actions, contract.ActionEvent{
					EventID:     sources.EventID(sess.SessionID, "ui", seq),
					SessionID:   sess.SessionID,
					Seq:         seq,
					TS:          time.UnixMilli(ts).UTC().Format(time.RFC3339),
					ToolName:    name,
					Kind:        kindA,
					ToolClass:   class,
					Input:       input,
					RiskSignals: signals,
				})
				seq++
			}
		}
		if m.TokensIn > 0 || m.TokensOut > 0 {
			ts := m.Ts
			if ts == 0 {
				ts = ended
			}
			sess.Turns = append(sess.Turns, contract.Turn{
				TurnID:           redact.Cap(taskID+":"+itoa(i), 200),
				TS:               time.UnixMilli(ts).UTC().Format(time.RFC3339),
				InputTokens:      m.TokensIn,
				OutputTokens:     m.TokensOut,
				CacheReadTokens:  m.CacheReads,
				CacheWriteTokens: m.CacheWrites,
			})
		}
	}
	if len(sess.Turns) == 0 && len(sess.Actions) == 0 {
		return nil, false
	}
	if started == 0 {
		started = sources.FileMTimeMS(fp)
		ended = started
	}
	sess.StartedAt = time.UnixMilli(started).UTC().Format(time.RFC3339)
	sess.EndedAt = time.UnixMilli(ended).UTC().Format(time.RFC3339)
	sess.PromptSecrets = prompts.Hits()
	return sess, false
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
