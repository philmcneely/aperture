package sources

import (
	"sort"
	"strings"
	"sync"
)

// Diagnostic is one bounded, content-free parser diagnostic kind. Messages
// carry categories/counts only — never raw file content, prompts, or secrets.
type Diagnostic struct {
	Kind    string `json:"kind"`
	Count   int    `json:"count"`
	Message string `json:"message,omitempty"`
}

const maxDiagnosticKinds = 12

// Diagnostics collects parser diagnostics during one source scan.
type Diagnostics struct {
	mu      sync.Mutex
	entries map[string]*Diagnostic
}

// NewDiagnostics creates an empty bounded diagnostics collector.
func NewDiagnostics() *Diagnostics {
	return &Diagnostics{entries: map[string]*Diagnostic{}}
}

// AddCount records a diagnostic count for a kind with an optional safe message.
func (d *Diagnostics) AddCount(kind string, count int, message string) {
	if d == nil || count <= 0 {
		return
	}
	kind = strings.TrimSpace(kind)
	if kind == "" {
		kind = "parser"
	}
	if len(kind) > 64 {
		kind = kind[:64]
	}
	if len(message) > 200 {
		message = message[:200]
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.entries == nil {
		d.entries = map[string]*Diagnostic{}
	}
	entry, ok := d.entries[kind]
	if !ok {
		if len(d.entries) >= maxDiagnosticKinds {
			return
		}
		entry = &Diagnostic{Kind: kind, Message: message}
		d.entries[kind] = entry
	}
	entry.Count += count
	if entry.Count > 1_000_000 {
		entry.Count = 1_000_000
	}
	if entry.Message == "" {
		entry.Message = message
	}
}

// List returns diagnostics sorted by kind for deterministic telemetry.
func (d *Diagnostics) List() []Diagnostic {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.entries) == 0 {
		return nil
	}
	out := make([]Diagnostic, 0, len(d.entries))
	for _, entry := range d.entries {
		out = append(out, *entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// Empty reports whether no diagnostics were recorded.
func (d *Diagnostics) Empty() bool {
	if d == nil {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.entries) == 0
}
