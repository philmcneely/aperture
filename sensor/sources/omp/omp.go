// Package omp reads oh-my-pi (omp) session transcripts. omp inherits the Pi
// session JSONL format: a session header followed by typed tree entries
// (message user/assistant/toolResult/developer, model_change, toolCall blocks,
// per-message usage, bashExecution). This adapter reuses the Pi parser with the
// omp slug and discovers the default profile, named profiles, and optional XDG
// store locations. Prompt-secret scanning stays limited to user message text
// (assistant, thinking, toolResult, developer, and bash output excluded by the
// shared parser).
package omp

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sources/pi"
)

const slug = "omp"

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, root := range ompRoots() {
		if realDir(root) {
			return true
		}
	}
	return false
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	var out []contract.Session
	seen := map[string]bool{}
	for _, root := range ompRoots() {
		for _, fp := range sources.WalkJSONL(root, false, 1000) {
			if !regularFile(fp) {
				continue
			}
			if sources.FileMTimeMS(fp) < opts.SinceMillis {
				continue
			}
			sess := pi.ParseSessionFile(fp, slug, opts.Attribution, opts.Diagnostics)
			if sess == nil {
				continue
			}
			key := strings.ToLower(sess.ExternalSessionID)
			if key != "" && seen[key] {
				continue
			}
			if beforeSince(sess, opts.SinceMillis) {
				continue
			}
			if key != "" {
				seen[key] = true
			}
			out = append(out, *sess)
		}
	}
	return out, nil
}

func ompRoots() []string {
	var out []string
	seen := map[string]bool{}
	add := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "" || path == "." || seen[path] {
			return
		}
		if !realDir(path) {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	for _, root := range paths.ResolveAll("omp.sessions") {
		add(root)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return out
	}
	// Named profiles under ~/.omp/profiles/<name>/agent/sessions.
	addProfileSessions := func(profilesRoot, suffix string) {
		if !realDir(profilesRoot) {
			return
		}
		entries, err := os.ReadDir(profilesRoot)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			add(filepath.Join(profilesRoot, entry.Name(), suffix))
		}
	}
	if configured := strings.TrimSpace(os.Getenv("PI_CODING_AGENT_DIR")); configured == "" {
		addProfileSessions(filepath.Join(home, ".omp", "profiles"), filepath.Join("agent", "sessions"))
	}
	xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME"))
	if xdg == "" {
		xdg = filepath.Join(home, ".local", "share")
	}
	addProfileSessions(filepath.Join(xdg, "omp", "profiles"), "sessions")
	return out
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func regularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 || sess == nil {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	if ts == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return t.UnixMilli() < sinceMillis
}
