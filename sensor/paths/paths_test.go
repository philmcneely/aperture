package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegistryInvariants(t *testing.T) {
	seen := map[string]bool{}
	for _, b := range KnownPaths {
		if b.Slug == "" || b.Description == "" || b.Kind == "" {
			t.Fatalf("bundle missing fields: %+v", b)
		}
		if seen[b.Slug] {
			t.Fatalf("duplicate slug %s", b.Slug)
		}
		seen[b.Slug] = true
		if len(b.Candidates) == 0 {
			t.Fatalf("%s: no candidates", b.Slug)
		}
		for o, list := range b.Candidates {
			if o != Darwin && o != Linux && o != Win32 {
				t.Fatalf("%s: unknown OS %s", b.Slug, o)
			}
			for _, c := range list {
				if !strings.Contains(c, "{home}") && !strings.Contains(c, "{appsup}") &&
					!strings.Contains(c, "{appdata}") && !strings.Contains(c, "{localappdata}") &&
					!strings.Contains(c, "{caches}") {
					t.Fatalf("%s: candidate not templated: %s", b.Slug, c)
				}
			}
		}
	}
}

func TestWindowsCandidatesUseFromSlash(t *testing.T) {
	p := ExpandFor("{home}/.claude/projects", Win32)
	if strings.Contains(p, "/") {
		t.Fatalf("windows path must use backslashes: %s", p)
	}
	if !strings.Contains(p, ".claude") {
		t.Fatalf("unexpected expansion: %s", p)
	}
}

func TestEnvOverride(t *testing.T) {
	t.Setenv("APERTURE_TEST_HOME", "/custom/root")
	got := ExpandFor("{env:APERTURE_TEST_HOME|{home}/.default}/sessions", Linux)
	if got != "/custom/root/sessions" {
		t.Fatalf("env override failed: %s", got)
	}
	t.Setenv("APERTURE_TEST_HOME", "")
	got = ExpandFor("{env:APERTURE_TEST_HOME|{home}/.default}/sessions", Linux)
	if !strings.HasSuffix(got, "/.default/sessions") {
		t.Fatalf("default fallback failed: %s", got)
	}
}

func TestResolveAllMultiInstall(t *testing.T) {
	// Simulate a machine with the Claude Code projects dir present.
	// os.UserHomeDir reads $HOME on unix but %USERPROFILE% on Windows —
	// set both so the test runs on every CI OS.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".claude", "projects")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	got := ResolveAll("claude-code.projects")
	if len(got) != 1 || got[0] != dir {
		t.Fatalf("expected [%s], got %v", dir, got)
	}
	if Resolve("claude-code.projects") != dir {
		t.Fatal("Resolve must return first existing candidate")
	}
	if Resolve("no-such-slug") != "" {
		t.Fatal("unknown slug must resolve empty")
	}
}

func TestAllCandidatesExpandCleanlyOnAllOS(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	checked := 0
	for _, b := range KnownPaths {
		for _, o := range []OS{Darwin, Linux, Win32} {
			cands := b.Candidates[o]
			if len(cands) == 0 {
				t.Fatalf("%s: no candidates for %s", b.Slug, o)
			}
			for _, tmpl := range cands {
				p := ExpandFor(tmpl, o)
				checked++
				if p == "" {
					t.Fatalf("%s: %s candidate expanded empty", b.Slug, o)
				}
				if strings.Contains(p, "{") || strings.Contains(p, "}") {
					t.Fatalf("%s: unresolved template in %s expansion: %s", b.Slug, o, p)
				}
			}
		}
	}
	if checked < 120 {
		t.Fatalf("expected broad cross-platform candidate coverage, checked %d", checked)
	}
}

func TestAllWindowsCandidatesExpandCleanly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("VSCODE_APPDATA", "")
	t.Setenv("VSCODE_AGENT_FOLDER", "")
	t.Setenv("CURSOR_CONFIG_DIR", "")
	t.Setenv("PI_CODING_AGENT_DIR", "")
	t.Setenv("PI_CODING_AGENT_SESSION_DIR", "")
	checked := 0
	winHome := strings.ReplaceAll(home, "/", "\\")
	for _, b := range KnownPaths {
		for _, tmpl := range b.Candidates[Win32] {
			p := ExpandFor(tmpl, Win32)
			checked++
			if strings.Contains(p, "/") {
				t.Fatalf("%s: windows expansion contains forward slash: %s", b.Slug, p)
			}
			if strings.Contains(p, "{") || strings.Contains(p, "}") {
				t.Fatalf("%s: unresolved template in windows expansion: %s", b.Slug, p)
			}
			if !strings.Contains(p, winHome) {
				t.Fatalf("%s: windows expansion lost home root: %s", b.Slug, p)
			}
		}
	}
	if checked < 40 {
		t.Fatalf("expected broad windows candidate coverage, checked %d", checked)
	}
}

func TestCursorChatsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CURSOR_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	b := Find("cursor.chats")
	if b == nil {
		t.Fatal("cursor.chats bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 cursor chats path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".cursor", "chats")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default cursor chats=%q want %q", o, got, wantDefault)
		}
	}
	custom := filepath.Join(home, "custom-cursor")
	t.Setenv("CURSOR_CONFIG_DIR", custom)
	wantCustom := filepath.Join(custom, "chats")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCustom) {
			t.Fatalf("%s CURSOR_CONFIG_DIR cursor chats=%q want %q", o, got, wantCustom)
		}
	}
	t.Setenv("CURSOR_CONFIG_DIR", "")
	xdg := filepath.Join(home, "custom-xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	wantXDG := filepath.Join(xdg, "cursor", "chats")
	for _, o := range []OS{Darwin, Linux} {
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantXDG) {
			t.Fatalf("%s XDG cursor chats=%q want %q", o, got, wantXDG)
		}
	}
	if len(b.Candidates[Win32]) != 1 || strings.Contains(b.Candidates[Win32][0], "XDG_CONFIG_HOME") {
		t.Fatalf("win32 cursor chats must not use XDG override: %v", b.Candidates[Win32])
	}
}

func TestCrushProjectsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CRUSH_GLOBAL_DATA", "")
	t.Setenv("XDG_DATA_HOME", "")
	b := Find("crush.projects")
	if b == nil {
		t.Fatal("crush.projects bundle missing")
	}
	for _, o := range []OS{Darwin, Linux} {
		got := ExpandFor(b.Candidates[o][0], o)
		want := filepath.Join(home, ".local", "share", "crush", "projects.json")
		if filepath.ToSlash(got) != filepath.ToSlash(want) {
			t.Fatalf("%s default crush projects path=%q want %q", o, got, want)
		}
	}
	win := ExpandFor(b.Candidates[Win32][0], Win32)
	if strings.Contains(win, "/") || !strings.HasSuffix(win, `crush\projects.json`) {
		t.Fatalf("win32 crush projects path wrong: %q", win)
	}
	xdg := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdg)
	got := ExpandFor(b.Candidates[Linux][0], Linux)
	want := filepath.Join(xdg, "crush", "projects.json")
	if filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("xdg crush projects path=%q want %q", got, want)
	}
	t.Setenv("XDG_DATA_HOME", "")
	cr := t.TempDir()
	t.Setenv("CRUSH_GLOBAL_DATA", cr)
	got = ExpandFor(b.Candidates[Linux][0], Linux)
	want = filepath.Join(cr, "projects.json")
	if filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("override crush projects path=%q want %q", got, want)
	}
}

func TestPiSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PI_CODING_AGENT_DIR", "")
	t.Setenv("PI_CODING_AGENT_SESSION_DIR", "")
	b := Find("pi.sessions")
	if b == nil {
		t.Fatal("pi.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 pi path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".pi", "agent", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default pi sessions=%q want %q", o, got, wantDefault)
		}
	}
	agentDir := filepath.Join(home, "custom-agent")
	t.Setenv("PI_CODING_AGENT_DIR", agentDir)
	wantAgent := filepath.Join(agentDir, "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantAgent) {
			t.Fatalf("%s PI_CODING_AGENT_DIR pi sessions=%q want %q", o, got, wantAgent)
		}
	}
	sessionDir := filepath.Join(home, "custom-sessions")
	t.Setenv("PI_CODING_AGENT_SESSION_DIR", sessionDir)
	wantSessionDir := sessionDir
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantSessionDir) {
			t.Fatalf("%s PI_CODING_AGENT_SESSION_DIR pi sessions=%q want %q", o, got, wantSessionDir)
		}
	}
}

func TestOmpSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PI_CODING_AGENT_DIR", "")
	t.Setenv("XDG_DATA_HOME", "")
	b := Find("omp.sessions")
	if b == nil {
		t.Fatal("omp.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 omp path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".omp", "agent", "sessions")
	wantXDG := filepath.Join(home, ".local", "share", "omp", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default omp sessions=%q want %q", o, got, wantDefault)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantXDG) {
			t.Fatalf("%s XDG omp sessions=%q want %q", o, got, wantXDG)
		}
	}
	agentDir := filepath.Join(home, "custom-agent")
	t.Setenv("PI_CODING_AGENT_DIR", agentDir)
	wantAgent := filepath.Join(agentDir, "sessions")
	if got := ExpandFor(b.Candidates[Linux][0], Linux); normalize(got, Linux) != filepath.ToSlash(wantAgent) {
		t.Fatalf("PI_CODING_AGENT_DIR omp sessions=%q want %q", got, wantAgent)
	}
	xdg := filepath.Join(home, "custom-xdg")
	t.Setenv("XDG_DATA_HOME", xdg)
	wantCustomXDG := filepath.Join(xdg, "omp", "sessions")
	if got := ExpandFor(b.Candidates[Win32][1], Win32); normalize(got, Win32) != filepath.ToSlash(wantCustomXDG) {
		t.Fatalf("XDG_DATA_HOME omp sessions=%q want %q", got, wantCustomXDG)
	}
}

func TestJcodeSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("JCODE_HOME", "")
	b := Find("jcode.sessions")
	if b == nil {
		t.Fatal("jcode.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 jcode path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	want := filepath.Join(home, ".jcode", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(want) {
			t.Fatalf("%s default jcode sessions=%q want %q", o, got, want)
		}
	}
	custom := filepath.Join(home, "custom-jcode")
	t.Setenv("JCODE_HOME", custom)
	wantCustom := filepath.Join(custom, "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCustom) {
			t.Fatalf("%s JCODE_HOME sessions=%q want %q", o, got, wantCustom)
		}
	}
}

func TestIflowSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("IFLOW_HOME", "")
	b := Find("iflow.sessions")
	if b == nil {
		t.Fatal("iflow.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 iflow path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	want := filepath.Join(home, ".iflow", "projects")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(want) {
			t.Fatalf("%s default iflow sessions=%q want %q", o, got, want)
		}
	}
	custom := filepath.Join(home, "custom-iflow")
	t.Setenv("IFLOW_HOME", custom)
	wantCustom := filepath.Join(custom, "projects")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCustom) {
			t.Fatalf("%s IFLOW_HOME sessions=%q want %q", o, got, wantCustom)
		}
	}
}

func TestFreehandSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("FREEHAND_HOME", "")
	b := Find("freehand.sessions")
	if b == nil {
		t.Fatal("freehand.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 freehand path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	want := filepath.Join(home, ".freehand", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(want) {
			t.Fatalf("%s default freehand sessions=%q want %q", o, got, want)
		}
	}
	custom := filepath.Join(home, "custom-freehand")
	t.Setenv("FREEHAND_HOME", custom)
	wantCustom := filepath.Join(custom, "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCustom) {
			t.Fatalf("%s FREEHAND_HOME sessions=%q want %q", o, got, wantCustom)
		}
	}
}

func TestTauSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TAU_HOME", "")
	b := Find("tau.sessions")
	if b == nil {
		t.Fatal("tau.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 tau path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	want := filepath.Join(home, ".tau", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(want) {
			t.Fatalf("%s default tau sessions=%q want %q", o, got, want)
		}
	}
	custom := filepath.Join(home, "custom-tau")
	t.Setenv("TAU_HOME", custom)
	wantCustom := filepath.Join(custom, "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCustom) {
			t.Fatalf("%s TAU_HOME sessions=%q want %q", o, got, wantCustom)
		}
	}
}

func TestCodexRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEX_HOME", "")
	b := Find("codex.sessions")
	if b == nil {
		t.Fatal("codex.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 codex path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantSessions := filepath.Join(home, ".codex", "sessions")
	wantArchived := filepath.Join(home, ".codex", "archived_sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantSessions) {
			t.Fatalf("%s default codex sessions=%q want %q", o, got, wantSessions)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantArchived) {
			t.Fatalf("%s default codex archived=%q want %q", o, got, wantArchived)
		}
	}
	custom := filepath.Join(home, "custom-codex")
	t.Setenv("CODEX_HOME", custom)
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(filepath.Join(custom, "sessions")) {
			t.Fatalf("%s CODEX_HOME sessions=%q", o, got)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(filepath.Join(custom, "archived_sessions")) {
			t.Fatalf("%s CODEX_HOME archived=%q", o, got)
		}
	}
	for _, slug := range []string{"codex.history", "codex.config"} {
		b := Find(slug)
		if b == nil {
			t.Fatalf("%s bundle missing", slug)
		}
		got := ExpandFor(b.Candidates[Linux][0], Linux)
		if !strings.HasPrefix(filepath.ToSlash(got), filepath.ToSlash(custom)+"/") {
			t.Fatalf("%s CODEX_HOME path wrong: %q", slug, got)
		}
	}
}

func TestOpenInterpreterSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("INTERPRETER_HOME", "")
	b := Find("open-interpreter.sessions")
	if b == nil {
		t.Fatal("open-interpreter.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 open-interpreter path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantSessions := filepath.Join(home, ".openinterpreter", "sessions")
	wantArchived := filepath.Join(home, ".openinterpreter", "archived_sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantSessions) {
			t.Fatalf("%s default open-interpreter sessions=%q want %q", o, got, wantSessions)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantArchived) {
			t.Fatalf("%s default open-interpreter archived=%q want %q", o, got, wantArchived)
		}
	}
	custom := filepath.Join(home, "custom-oi")
	t.Setenv("INTERPRETER_HOME", custom)
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(filepath.Join(custom, "sessions")) {
			t.Fatalf("%s INTERPRETER_HOME sessions=%q", o, got)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(filepath.Join(custom, "archived_sessions")) {
			t.Fatalf("%s INTERPRETER_HOME archived=%q", o, got)
		}
	}
}

func TestGooseRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("GOOSE_PATH_ROOT", "")
	b := Find("goose.sessions")
	if b == nil {
		t.Fatal("goose.sessions bundle missing")
	}
	normalize := func(path string, o OS) string {
		if o == Win32 {
			if strings.Contains(path, "/") {
				t.Fatalf("win32 goose path has forward slash: %q", path)
			}
			path = strings.ReplaceAll(path, `\`, "/")
		}
		return filepath.ToSlash(path)
	}
	contains := func(list []string, want string) bool {
		for _, item := range list {
			if item == want {
				return true
			}
		}
		return false
	}
	for _, o := range []OS{Darwin, Linux, Win32} {
		var expanded []string
		for _, tmpl := range b.Candidates[o] {
			expanded = append(expanded, normalize(ExpandFor(tmpl, o), o))
		}
		var wantDefault string
		if o == Win32 {
			appdata := normalize(ExpandFor("{appdata}", o), o)
			wantDefault = filepath.ToSlash(filepath.Join(appdata, "Block", "goose", "data", "sessions"))
		} else {
			wantDefault = filepath.ToSlash(filepath.Join(home, ".local", "share", "goose", "sessions"))
		}
		if got := expanded[0]; got != wantDefault {
			t.Fatalf("%s default goose path=%q want %q", o, got, wantDefault)
		}
	}
	xdg := filepath.Join(home, "xdg-data")
	t.Setenv("XDG_DATA_HOME", xdg)
	for _, o := range []OS{Darwin, Linux} {
		if got, want := normalize(ExpandFor(b.Candidates[o][0], o), o), filepath.ToSlash(filepath.Join(xdg, "goose", "sessions")); got != want {
			t.Fatalf("%s XDG goose path=%q want %q", o, got, want)
		}
	}
	if got := normalize(ExpandFor(b.Candidates[Win32][0], Win32), Win32); strings.Contains(got, "xdg-data") {
		t.Fatalf("win32 must ignore XDG_DATA_HOME: %s", got)
	}
	root := filepath.Join(home, "goose-root")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("GOOSE_PATH_ROOT", root)
	wantRoot := filepath.ToSlash(filepath.Join(root, "data", "sessions"))
	for _, o := range []OS{Darwin, Linux} {
		var expanded []string
		for _, tmpl := range b.Candidates[o] {
			expanded = append(expanded, normalize(ExpandFor(tmpl, o), o))
		}
		if !contains(expanded, wantRoot) {
			t.Fatalf("%s GOOSE_PATH_ROOT path missing: %v", o, expanded)
		}
	}
	if got := normalize(ExpandFor(b.Candidates[Win32][0], Win32), Win32); got != wantRoot {
		t.Fatalf("win32 GOOSE_PATH_ROOT=%q want %q", got, wantRoot)
	}
}

func TestVSCodeRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("VSCODE_APPDATA", "")
	t.Setenv("VSCODE_AGENT_FOLDER", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	b := Find("vscode.workspaceStorage")
	if b == nil {
		t.Fatal("vscode.workspaceStorage bundle missing")
	}
	normalize := func(path string, o OS) string {
		if o == Win32 {
			if strings.Contains(path, "/") {
				t.Fatalf("win32 vscode path has forward slash: %q", path)
			}
			path = strings.ReplaceAll(path, `\`, "/")
		}
		return filepath.ToSlash(path)
	}
	contains := func(list []string, want string) bool {
		for _, item := range list {
			if item == want {
				return true
			}
		}
		return false
	}
	for _, o := range []OS{Darwin, Linux, Win32} {
		var expanded []string
		for _, tmpl := range b.Candidates[o] {
			expanded = append(expanded, normalize(ExpandFor(tmpl, o), o))
		}
		appsup := normalize(ExpandFor("{appsup}", o), o)
		for _, editor := range []string{"Code", "Code - Insiders", "VSCodium"} {
			want := filepath.ToSlash(filepath.Join(appsup, editor, "User", "workspaceStorage"))
			if !contains(expanded, want) {
				t.Fatalf("%s default %s workspaceStorage missing: %v", o, editor, expanded)
			}
		}
		homeForOS := home
		if o == Win32 {
			homeForOS = strings.ReplaceAll(home, "/", `\`)
		}
		wantServer := filepath.ToSlash(filepath.Join(normalize(homeForOS, o), ".vscode-server", "data", "User", "workspaceStorage"))
		if !contains(expanded, wantServer) {
			t.Fatalf("%s default vscode-server path missing: %v", o, expanded)
		}
	}
	appDataOverride := filepath.Join(home, "custom-appdata")
	t.Setenv("VSCODE_APPDATA", appDataOverride)
	t.Setenv("VSCODE_AGENT_FOLDER", "")
	for _, o := range []OS{Darwin, Linux, Win32} {
		var expanded []string
		for _, tmpl := range b.Candidates[o] {
			expanded = append(expanded, normalize(ExpandFor(tmpl, o), o))
		}
		for _, editor := range []string{"Code", "Code - Insiders", "VSCodium"} {
			want := filepath.ToSlash(filepath.Join(appDataOverride, editor, "User", "workspaceStorage"))
			if !contains(expanded, want) {
				t.Fatalf("%s VSCODE_APPDATA %s path missing: %v", o, editor, expanded)
			}
		}
	}
	agentOverride := filepath.Join(home, "custom-agent")
	t.Setenv("VSCODE_APPDATA", "")
	t.Setenv("VSCODE_AGENT_FOLDER", agentOverride)
	for _, o := range []OS{Darwin, Linux, Win32} {
		var expanded []string
		for _, tmpl := range b.Candidates[o] {
			expanded = append(expanded, normalize(ExpandFor(tmpl, o), o))
		}
		want := filepath.ToSlash(filepath.Join(agentOverride, "data", "User", "workspaceStorage"))
		if !contains(expanded, want) {
			t.Fatalf("%s VSCODE_AGENT_FOLDER path missing: %v", o, expanded)
		}
	}
	xdg := filepath.Join(home, "xdg-config")
	t.Setenv("VSCODE_AGENT_FOLDER", "")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	linuxExpanded := []string{}
	for _, tmpl := range b.Candidates[Linux] {
		linuxExpanded = append(linuxExpanded, normalize(ExpandFor(tmpl, Linux), Linux))
	}
	for _, editor := range []string{"Code", "Code - Insiders", "VSCodium"} {
		want := filepath.ToSlash(filepath.Join(xdg, editor, "User", "workspaceStorage"))
		if !contains(linuxExpanded, want) {
			t.Fatalf("linux XDG_CONFIG_HOME %s path missing: %v", editor, linuxExpanded)
		}
	}
	darwinCode := normalize(ExpandFor(b.Candidates[Darwin][0], Darwin), Darwin)
	if strings.Contains(darwinCode, "xdg-config") {
		t.Fatalf("darwin must ignore XDG_CONFIG_HOME: %s", darwinCode)
	}
	winCode := normalize(ExpandFor(b.Candidates[Win32][0], Win32), Win32)
	if strings.Contains(winCode, "xdg-config") {
		t.Fatalf("win32 must ignore XDG_CONFIG_HOME: %s", winCode)
	}
}

func TestGeminiCLIRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("GEMINI_CLI_HOME", "")
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 gemini path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	chats := Find("gemini-cli.chats")
	settings := Find("gemini-cli.settings")
	if chats == nil || settings == nil {
		t.Fatal("gemini-cli path bundles missing")
	}
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got, want := normalize(ExpandFor(chats.Candidates[o][0], o), o), filepath.ToSlash(filepath.Join(home, ".gemini", "tmp")); got != want {
			t.Fatalf("%s default gemini chats=%q want %q", o, got, want)
		}
		if got, want := normalize(ExpandFor(chats.Candidates[o][1], o), o), filepath.ToSlash(filepath.Join(home, ".cache", ".gemini", "tmp")); got != want {
			t.Fatalf("%s sandbox gemini chats=%q want %q", o, got, want)
		}
		if got, want := normalize(ExpandFor(settings.Candidates[o][0], o), o), filepath.ToSlash(filepath.Join(home, ".gemini", "settings.json")); got != want {
			t.Fatalf("%s default gemini settings=%q want %q", o, got, want)
		}
	}
	custom := filepath.Join(home, "gemini-home")
	t.Setenv("GEMINI_CLI_HOME", custom)
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got, want := normalize(ExpandFor(chats.Candidates[o][0], o), o), filepath.ToSlash(filepath.Join(custom, ".gemini", "tmp")); got != want {
			t.Fatalf("%s GEMINI_CLI_HOME chats=%q want %q", o, got, want)
		}
		if got, want := normalize(ExpandFor(settings.Candidates[o][0], o), o), filepath.ToSlash(filepath.Join(custom, ".gemini", "settings.json")); got != want {
			t.Fatalf("%s GEMINI_CLI_HOME settings=%q want %q", o, got, want)
		}
	}
}

func TestOpenCodeRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 opencode path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	db := Find("opencode.db")
	storage := Find("opencode.storage")
	cfg := Find("opencode.config")
	if db == nil || storage == nil || cfg == nil {
		t.Fatal("opencode path bundles missing")
	}
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got, want := normalize(ExpandFor(db.Candidates[o][0], o), o), filepath.ToSlash(filepath.Join(home, ".local", "share", "opencode", "opencode.db")); got != want {
			t.Fatalf("%s default opencode.db=%q want %q", o, got, want)
		}
		if got, want := normalize(ExpandFor(storage.Candidates[o][0], o), o), filepath.ToSlash(filepath.Join(home, ".local", "share", "opencode", "storage")); got != want {
			t.Fatalf("%s default opencode.storage=%q want %q", o, got, want)
		}
	}
	customData := filepath.Join(home, "xdg-data")
	customConfig := filepath.Join(home, "xdg-config")
	t.Setenv("XDG_DATA_HOME", customData)
	t.Setenv("XDG_CONFIG_HOME", customConfig)
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got, want := normalize(ExpandFor(db.Candidates[o][0], o), o), filepath.ToSlash(filepath.Join(customData, "opencode", "opencode.db")); got != want {
			t.Fatalf("%s XDG opencode.db=%q want %q", o, got, want)
		}
		if got, want := normalize(ExpandFor(storage.Candidates[o][0], o), o), filepath.ToSlash(filepath.Join(customData, "opencode", "storage")); got != want {
			t.Fatalf("%s XDG opencode.storage=%q want %q", o, got, want)
		}
		wantCfg := filepath.Join(customConfig, "opencode", "opencode.json")
		if o == Win32 {
			wantCfg = filepath.Join(home, ".config", "opencode", "opencode.json")
		}
		if got, want := normalize(ExpandFor(cfg.Candidates[o][0], o), o), filepath.ToSlash(wantCfg); got != want {
			t.Fatalf("%s opencode.config=%q want %q", o, got, want)
		}
	}
}

func TestMimoCodeDBRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("MIMOCODE_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	b := Find("mimo-code.db")
	if b == nil {
		t.Fatal("mimo-code.db bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 mimo-code path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".local", "share", "mimocode", "mimocode.db")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default mimo-code db=%q want %q", o, got, wantDefault)
		}
	}
	xdg := filepath.Join(home, "xdg-data")
	t.Setenv("XDG_DATA_HOME", xdg)
	wantXDG := filepath.Join(xdg, "mimocode", "mimocode.db")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantXDG) {
			t.Fatalf("%s XDG_DATA_HOME mimo-code db=%q want %q", o, got, wantXDG)
		}
	}
	mimoHome := filepath.Join(home, "mimo-home")
	t.Setenv("MIMOCODE_HOME", mimoHome)
	wantHome := filepath.Join(mimoHome, "data", "mimocode.db")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantHome) {
			t.Fatalf("%s MIMOCODE_HOME mimo-code db=%q want %q", o, got, wantHome)
		}
	}
}

func TestLettaCodeSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LETTA_CONFIG_DIR", "")
	t.Setenv("LETTA_LOCAL_BACKEND_DIR", "")
	b := Find("letta-code.sessions")
	if b == nil {
		t.Fatal("letta-code.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 letta-code path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".letta", "lc-local-backend", "conversations")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default letta-code sessions=%q want %q", o, got, wantDefault)
		}
	}
	altConfig := filepath.Join(home, "alt-letta")
	t.Setenv("LETTA_CONFIG_DIR", altConfig)
	wantConfig := filepath.Join(altConfig, "lc-local-backend", "conversations")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantConfig) {
			t.Fatalf("%s LETTA_CONFIG_DIR letta-code sessions=%q want %q", o, got, wantConfig)
		}
	}
	customBackend := filepath.Join(home, "custom-letta-backend")
	t.Setenv("LETTA_LOCAL_BACKEND_DIR", customBackend)
	wantBackend := filepath.Join(customBackend, "conversations")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantBackend) {
			t.Fatalf("%s LETTA_LOCAL_BACKEND_DIR letta-code sessions=%q want %q", o, got, wantBackend)
		}
	}
}

func TestReasonixSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("REASONIX_HOME", "")
	t.Setenv("REASONIX_STATE_HOME", "")
	b := Find("reasonix.sessions")
	if b == nil {
		t.Fatal("reasonix.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 reasonix path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	for _, o := range []OS{Darwin, Linux, Win32} {
		base := filepath.Join(home, ".reasonix")
		if o == Win32 {
			base = filepath.Join(home, "AppData", "Roaming", "reasonix")
		}
		if len(b.Candidates[o]) < 2 {
			t.Fatalf("%s reasonix candidates=%v want sessions+projects", o, b.Candidates[o])
		}
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(filepath.Join(base, "sessions")) {
			t.Fatalf("%s default reasonix sessions=%q want %q", o, got, filepath.Join(base, "sessions"))
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(filepath.Join(base, "projects")) {
			t.Fatalf("%s default reasonix projects=%q want %q", o, got, filepath.Join(base, "projects"))
		}
	}
	customHome := filepath.Join(home, "custom-reasonix")
	t.Setenv("REASONIX_HOME", customHome)
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(filepath.Join(customHome, "sessions")) {
			t.Fatalf("%s REASONIX_HOME reasonix sessions=%q", o, got)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(filepath.Join(customHome, "projects")) {
			t.Fatalf("%s REASONIX_HOME reasonix projects=%q", o, got)
		}
	}
	customState := filepath.Join(home, "custom-state")
	t.Setenv("REASONIX_STATE_HOME", customState)
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(filepath.Join(customState, "sessions")) {
			t.Fatalf("%s REASONIX_STATE_HOME reasonix sessions=%q", o, got)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(filepath.Join(customState, "projects")) {
			t.Fatalf("%s REASONIX_STATE_HOME reasonix projects=%q", o, got)
		}
	}
}

func TestContinueSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CONTINUE_GLOBAL_DIR", "")
	b := Find("continue.sessions")
	if b == nil {
		t.Fatal("continue.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 continue path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".continue", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default continue sessions=%q want %q", o, got, wantDefault)
		}
	}
	custom := filepath.Join(home, "custom-continue")
	t.Setenv("CONTINUE_GLOBAL_DIR", custom)
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(filepath.Join(custom, "sessions")) {
			t.Fatalf("%s CONTINUE_GLOBAL_DIR continue sessions=%q", o, got)
		}
	}
	t.Setenv("CONTINUE_GLOBAL_DIR", "   ")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s whitespace CONTINUE_GLOBAL_DIR continue sessions=%q", o, got)
		}
	}
}

func TestPaseoRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PASEO_HOME", "")
	b := Find("paseo.db")
	if b == nil {
		t.Fatal("paseo.db bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 paseo path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".paseo", "paseo.db")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default paseo db=%q want %q", o, got, wantDefault)
		}
	}
	custom := filepath.Join(home, "custom-paseo")
	t.Setenv("PASEO_HOME", custom)
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(filepath.Join(custom, "paseo.db")) {
			t.Fatalf("%s PASEO_HOME paseo db=%q", o, got)
		}
	}
	t.Setenv("PASEO_HOME", "   ")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s whitespace PASEO_HOME paseo db=%q", o, got)
		}
	}
}

func TestDeepSeekHarnessSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("DSH_HOME", "")
	b := Find("deepseek-harness.sessions")
	if b == nil {
		t.Fatal("deepseek-harness.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 deepseek-harness path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".dsh", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default deepseek-harness sessions=%q want %q", o, got, wantDefault)
		}
	}
	custom := filepath.Join(home, "custom-dsh")
	t.Setenv("DSH_HOME", custom)
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(filepath.Join(custom, "sessions")) {
			t.Fatalf("%s DSH_HOME deepseek-harness sessions=%q", o, got)
		}
	}
	t.Setenv("DSH_HOME", "   ")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s whitespace DSH_HOME deepseek-harness sessions=%q", o, got)
		}
	}
}

func TestMinimaxSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("MINIMAX_DATA_DIR", "")
	t.Setenv("MAVIS_DATA_DIR", "")
	b := Find("minimax.sessions")
	if b == nil {
		t.Fatal("minimax.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 minimax path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".minimax", "v2", "sessions")
	wantLegacy := filepath.Join(home, ".mavis", "v2", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default minimax sessions=%q want %q", o, got, wantDefault)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantLegacy) {
			t.Fatalf("%s legacy minimax sessions=%q want %q", o, got, wantLegacy)
		}
	}
	custom := filepath.Join(home, "custom-minimax")
	t.Setenv("MINIMAX_DATA_DIR", custom)
	wantCustom := filepath.Join(custom, "v2", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCustom) {
			t.Fatalf("%s MINIMAX_DATA_DIR sessions=%q want %q", o, got, wantCustom)
		}
	}
	t.Setenv("MINIMAX_DATA_DIR", "")
	mavis := filepath.Join(home, "custom-mavis")
	t.Setenv("MAVIS_DATA_DIR", mavis)
	wantMavis := filepath.Join(mavis, "v2", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantMavis) {
			t.Fatalf("%s MAVIS_DATA_DIR sessions=%q want %q", o, got, wantMavis)
		}
	}
}

func TestTraeSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TRAE_HOME", "")
	t.Setenv("TRAECLI_HOME", "")
	b := Find("trae.sessions")
	if b == nil {
		t.Fatal("trae.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 trae path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantSessions := filepath.Join(home, ".trae", "cli", "sessions")
	wantArchived := filepath.Join(home, ".trae", "cli", "archived_sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantSessions) {
			t.Fatalf("%s default trae sessions=%q want %q", o, got, wantSessions)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantArchived) {
			t.Fatalf("%s default trae archived=%q want %q", o, got, wantArchived)
		}
	}
	traeHome := filepath.Join(home, "custom-trae")
	t.Setenv("TRAE_HOME", traeHome)
	wantHomeSessions := filepath.Join(traeHome, "cli", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantHomeSessions) {
			t.Fatalf("%s TRAE_HOME sessions=%q want %q", o, got, wantHomeSessions)
		}
	}
	cliHome := filepath.Join(home, "custom-cli")
	t.Setenv("TRAECLI_HOME", cliHome)
	wantCliSessions := filepath.Join(cliHome, "sessions")
	wantCliArchived := filepath.Join(cliHome, "archived_sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCliSessions) {
			t.Fatalf("%s TRAECLI_HOME sessions=%q want %q", o, got, wantCliSessions)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantCliArchived) {
			t.Fatalf("%s TRAECLI_HOME archived=%q want %q", o, got, wantCliArchived)
		}
	}
}

func TestCodeWhaleSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEWHALE_HOME", "")
	b := Find("codewhale.sessions")
	if b == nil {
		t.Fatal("codewhale.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 codewhale path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".codewhale", "sessions")
	wantLegacy := filepath.Join(home, ".deepseek", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default codewhale sessions=%q want %q", o, got, wantDefault)
		}
		if got := ExpandFor(b.Candidates[o][1], o); normalize(got, o) != filepath.ToSlash(wantLegacy) {
			t.Fatalf("%s legacy codewhale sessions=%q want %q", o, got, wantLegacy)
		}
	}
	custom := filepath.Join(home, "custom-codewhale")
	t.Setenv("CODEWHALE_HOME", custom)
	wantCustom := filepath.Join(custom, "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCustom) {
			t.Fatalf("%s CODEWHALE_HOME sessions=%q want %q", o, got, wantCustom)
		}
	}
}

func TestQoderProjectsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("QODER_CONFIG_DIR", "")
	b := Find("qoder.projects")
	if b == nil {
		t.Fatal("qoder.projects bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 qoder path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	want := filepath.Join(home, ".qoder", "projects")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(want) {
			t.Fatalf("%s default qoder projects=%q want %q", o, got, want)
		}
	}
	custom := filepath.Join(home, "custom-qoder")
	t.Setenv("QODER_CONFIG_DIR", custom)
	wantCustom := filepath.Join(custom, "projects")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCustom) {
			t.Fatalf("%s QODER_CONFIG_DIR projects=%q want %q", o, got, wantCustom)
		}
	}
}

func TestCodeBuddyProjectsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEBUDDY_CONFIG_DIR", "")
	b := Find("codebuddy.projects")
	if b == nil {
		t.Fatal("codebuddy.projects bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 codebuddy path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	want := filepath.Join(home, ".codebuddy", "projects")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(want) {
			t.Fatalf("%s default codebuddy projects=%q want %q", o, got, want)
		}
	}
	custom := filepath.Join(home, "custom-codebuddy")
	t.Setenv("CODEBUDDY_CONFIG_DIR", custom)
	wantCustom := filepath.Join(custom, "projects")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(wantCustom) {
			t.Fatalf("%s CODEBUDDY_CONFIG_DIR projects=%q want %q", o, got, wantCustom)
		}
	}
}

func TestVibeSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("VIBE_HOME", "")
	t.Setenv("VIBE_SESSION_LOGGING__SAVE_DIR", "")
	b := Find("vibe.sessions")
	if b == nil {
		t.Fatal("vibe.sessions bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 vibe path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	want := filepath.Join(home, ".vibe", "logs", "session")
	for _, o := range []OS{Darwin, Linux, Win32} {
		if got := ExpandFor(b.Candidates[o][0], o); normalize(got, o) != filepath.ToSlash(want) {
			t.Fatalf("%s default vibe sessions=%q want %q", o, got, want)
		}
	}
	customHome := filepath.Join(home, "custom-vibe")
	t.Setenv("VIBE_HOME", customHome)
	wantHome := filepath.Join(customHome, "logs", "session")
	if got := ExpandFor(b.Candidates[Linux][0], Linux); normalize(got, Linux) != filepath.ToSlash(wantHome) {
		t.Fatalf("VIBE_HOME vibe sessions=%q want %q", got, wantHome)
	}
	customSave := filepath.Join(home, "custom-save")
	t.Setenv("VIBE_SESSION_LOGGING__SAVE_DIR", customSave)
	if got := ExpandFor(b.Candidates[Win32][0], Win32); normalize(got, Win32) != filepath.ToSlash(customSave) {
		t.Fatalf("VIBE_SESSION_LOGGING__SAVE_DIR vibe sessions=%q want %q", got, customSave)
	}
}

func TestZCodeDBRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("ZCODE_SESSION_DB_PATH", "")
	t.Setenv("ZCODE_SESSION_DB", "")
	t.Setenv("ZCODE_STORAGE_DIR", "")
	b := Find("zcode.db")
	if b == nil {
		t.Fatal("zcode.db bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 zcode path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	want := filepath.Join(home, ".zcode", "cli", "db", "db.sqlite")
	for _, o := range []OS{Darwin, Linux, Win32} {
		got := ExpandFor(b.Candidates[o][0], o)
		if normalize(got, o) != filepath.ToSlash(want) {
			t.Fatalf("%s default zcode db=%q want %q", o, got, want)
		}
	}
	storage := t.TempDir()
	custom := filepath.Join(storage, "custom.sqlite")
	t.Setenv("ZCODE_SESSION_DB_PATH", custom)
	if got := ExpandFor(b.Candidates[Linux][0], Linux); normalize(got, Linux) != filepath.ToSlash(custom) {
		t.Fatalf("ZCODE_SESSION_DB_PATH zcode db=%q want %q", got, custom)
	}
	t.Setenv("ZCODE_SESSION_DB_PATH", "")
	t.Setenv("ZCODE_SESSION_DB", custom)
	if got := ExpandFor(b.Candidates[Win32][0], Win32); normalize(got, Win32) != filepath.ToSlash(custom) {
		t.Fatalf("ZCODE_SESSION_DB zcode db=%q want %q", got, custom)
	}
}

func TestHermesHomeRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HERMES_HOME", "")
	t.Setenv("HERMES_DATA_DIR_SUFFIX", "")
	b := Find("hermes.home")
	if b == nil {
		t.Fatal("hermes.home bundle missing")
	}
	normalize := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 hermes path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantUnix := filepath.Join(home, ".hermes")
	for _, o := range []OS{Darwin, Linux} {
		got := ExpandFor(b.Candidates[o][0], o)
		if normalize(got, o) != filepath.ToSlash(wantUnix) {
			t.Fatalf("%s default hermes home=%q want %q", o, got, wantUnix)
		}
	}
	wantWin := filepath.Join(home, "AppData", "Local", "hermes")
	if got := ExpandFor(b.Candidates[Win32][0], Win32); normalize(got, Win32) != filepath.ToSlash(wantWin) {
		t.Fatalf("win32 default hermes home=%q want %q", got, wantWin)
	}
	if got := ExpandFor(b.Candidates[Win32][1], Win32); normalize(got, Win32) != filepath.ToSlash(wantUnix) {
		t.Fatalf("win32 legacy hermes home=%q want %q", got, wantUnix)
	}
	suffixHome := filepath.Join(home, ".hermes-canary")
	t.Setenv("HERMES_DATA_DIR_SUFFIX", "-canary")
	if got := ExpandFor(b.Candidates[Linux][1], Linux); normalize(got, Linux) != filepath.ToSlash(suffixHome) {
		t.Fatalf("suffixed hermes home=%q want %q", got, suffixHome)
	}
	if got := ExpandFor(b.Candidates[Win32][3], Win32); normalize(got, Win32) != filepath.ToSlash(suffixHome) {
		t.Fatalf("win32 suffixed hermes home=%q want %q", got, suffixHome)
	}
	t.Setenv("HERMES_DATA_DIR_SUFFIX", "")
	custom := t.TempDir()
	t.Setenv("HERMES_HOME", custom)
	for _, o := range []OS{Darwin, Linux, Win32} {
		got := ExpandFor(b.Candidates[o][0], o)
		if normalize(got, o) != filepath.ToSlash(custom) {
			t.Fatalf("%s HERMES_HOME=%q want %q", o, got, custom)
		}
	}
}

func TestWindsurfTranscriptsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	b := Find("windsurf.transcripts")
	if b == nil {
		t.Fatal("windsurf.transcripts bundle missing")
	}
	wants := []string{
		filepath.Join(home, ".windsurf", "transcripts"),
		filepath.Join(home, ".codeium", "windsurf", "transcripts"),
	}
	for _, o := range []OS{Darwin, Linux, Win32} {
		if len(b.Candidates[o]) != len(wants) {
			t.Fatalf("%s candidate count=%d want %d", o, len(b.Candidates[o]), len(wants))
		}
		for i, want := range wants {
			got := ExpandFor(b.Candidates[o][i], o)
			gotSlash := filepath.ToSlash(got)
			if o == Win32 {
				if strings.Contains(got, "/") {
					t.Fatalf("win32 windsurf transcripts path has forward slash: %q", got)
				}
				gotSlash = strings.ReplaceAll(got, `\`, "/")
			}
			if gotSlash != filepath.ToSlash(want) {
				t.Fatalf("%s candidate %d=%q want %q", o, i, got, want)
			}
		}
	}
	primary := filepath.Join(home, ".windsurf", "transcripts")
	legacy := filepath.Join(home, ".codeium", "windsurf", "transcripts")
	for _, dir := range []string{primary, legacy} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	resolved := ResolveAll("windsurf.transcripts")
	if len(resolved) != 2 || resolved[0] != primary || resolved[1] != legacy {
		t.Fatalf("windsurf transcripts resolve all=%v want [%s %s]", resolved, primary, legacy)
	}
}

func TestMuseSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("MUSE_SESSIONS_DIR", "")
	t.Setenv("XDG_DATA_HOME", "")
	b := Find("muse.sessions")
	if b == nil {
		t.Fatal("muse.sessions bundle missing")
	}
	normalizeOS := func(got string, o OS) string {
		if o == Win32 {
			if strings.Contains(got, "/") {
				t.Fatalf("win32 muse sessions path has forward slash: %q", got)
			}
			return strings.ReplaceAll(got, `\`, "/")
		}
		return filepath.ToSlash(got)
	}
	wantDefault := filepath.Join(home, ".local", "share", "muse", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		got := ExpandFor(b.Candidates[o][0], o)
		if normalizeOS(got, o) != filepath.ToSlash(wantDefault) {
			t.Fatalf("%s default muse sessions=%q want %q", o, got, wantDefault)
		}
	}
	xdg := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdg)
	wantXDG := filepath.Join(xdg, "muse", "sessions")
	for _, o := range []OS{Darwin, Linux, Win32} {
		got := ExpandFor(b.Candidates[o][0], o)
		if normalizeOS(got, o) != filepath.ToSlash(wantXDG) {
			t.Fatalf("%s xdg muse sessions=%q want %q", o, got, wantXDG)
		}
	}
	t.Setenv("XDG_DATA_HOME", "")
	custom := t.TempDir()
	t.Setenv("MUSE_SESSIONS_DIR", custom)
	for _, o := range []OS{Darwin, Linux, Win32} {
		got := ExpandFor(b.Candidates[o][0], o)
		if normalizeOS(got, o) != filepath.ToSlash(custom) {
			t.Fatalf("%s sessions override=%q want %q", o, got, custom)
		}
	}
}

func TestGrokRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("GROK_HOME", "")
	for _, tc := range []struct {
		slug string
		tail string
	}{
		{"grok.sessions", ".grok/sessions"},
		{"grok.agent-host", ".grok/agent-host/sessions"},
	} {
		b := Find(tc.slug)
		if b == nil {
			t.Fatalf("%s bundle missing", tc.slug)
		}
		for _, o := range []OS{Darwin, Linux, Win32} {
			got := ExpandFor(b.Candidates[o][0], o)
			want := filepath.Join(home, filepath.FromSlash(tc.tail))
			gotSlash := filepath.ToSlash(got)
			if o == Win32 {
				gotSlash = strings.ReplaceAll(got, `\`, "/")
				if strings.Contains(got, "/") {
					t.Fatalf("win32 %s path has forward slash: %q", tc.slug, got)
				}
			}
			if gotSlash != filepath.ToSlash(want) {
				t.Fatalf("%s candidate %q want %q", tc.slug, got, want)
			}
		}
	}
	custom := t.TempDir()
	t.Setenv("GROK_HOME", custom)
	for _, tc := range []struct {
		slug string
		tail string
	}{
		{"grok.sessions", "sessions"},
		{"grok.agent-host", "agent-host/sessions"},
	} {
		b := Find(tc.slug)
		for _, o := range []OS{Darwin, Linux, Win32} {
			got := ExpandFor(b.Candidates[o][0], o)
			want := filepath.Join(custom, filepath.FromSlash(tc.tail))
			gotSlash := filepath.ToSlash(got)
			if o == Win32 {
				gotSlash = strings.ReplaceAll(got, `\`, "/")
			}
			if gotSlash != filepath.ToSlash(want) {
				t.Fatalf("%s GROK_HOME candidate %q want %q", tc.slug, got, want)
			}
		}
	}
}

func TestAntigravityBrainRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	b := Find("antigravity.brain")
	if b == nil {
		t.Fatal("antigravity.brain bundle missing")
	}
	tails := []string{
		".gemini/antigravity-cli/brain",
		".gemini/antigravity/brain",
		".gemini/antigravity-ide/brain",
		".gemini/antigravity-backup/brain",
	}
	for _, o := range []OS{Darwin, Linux, Win32} {
		if len(b.Candidates[o]) != len(tails) {
			t.Fatalf("%s candidate count=%d want %d", o, len(b.Candidates[o]), len(tails))
		}
		for i, tail := range tails {
			got := ExpandFor(b.Candidates[o][i], o)
			want := filepath.Join(home, filepath.FromSlash(tail))
			gotSlash := filepath.ToSlash(got)
			if o == Win32 {
				gotSlash = strings.ReplaceAll(got, `\`, "/")
				if strings.Contains(got, "/") {
					t.Fatalf("win32 antigravity brain path has forward slash: %q", got)
				}
			}
			if gotSlash != filepath.ToSlash(want) {
				t.Fatalf("%s candidate %d=%q want %q", o, i, got, want)
			}
		}
	}
	cliRoot := filepath.Join(home, ".gemini", "antigravity-cli", "brain")
	appRoot := filepath.Join(home, ".gemini", "antigravity", "brain")
	for _, dir := range []string{cliRoot, appRoot} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	resolved := ResolveAll("antigravity.brain")
	if len(resolved) != 2 || resolved[0] != cliRoot || resolved[1] != appRoot {
		t.Fatalf("antigravity brain resolve all=%v want [%s %s]", resolved, cliRoot, appRoot)
	}
	if Resolve("antigravity.brain") != cliRoot {
		t.Fatalf("antigravity brain first resolve wrong: %q", Resolve("antigravity.brain"))
	}
}

func TestDevinCLIRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("DEVIN_SESSIONS_DIR", "")
	t.Setenv("DEVIN_DATA_DIR", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	b := Find("devin.cli")
	if b == nil {
		t.Fatal("devin.cli bundle missing")
	}
	gotDarwin := ExpandFor(b.Candidates[Darwin][0], Darwin)
	wantDarwin := filepath.Join(home, ".local", "share", "devin", "cli")
	if filepath.ToSlash(gotDarwin) != filepath.ToSlash(wantDarwin) {
		t.Fatalf("darwin default devin cli=%q want %q", gotDarwin, wantDarwin)
	}
	gotDarwinLegacy := ExpandFor(b.Candidates[Darwin][1], Darwin)
	wantDarwinLegacy := filepath.Join(home, "Library", "Application Support", "devin", "cli")
	if filepath.ToSlash(gotDarwinLegacy) != filepath.ToSlash(wantDarwinLegacy) {
		t.Fatalf("darwin legacy devin cli=%q want %q", gotDarwinLegacy, wantDarwinLegacy)
	}
	linuxWants := []string{
		filepath.Join(home, ".local", "share", "devin", "cli"),
		filepath.Join(home, ".config", "devin", "cli"),
		filepath.Join(home, "devin", "cli"),
	}
	for i, want := range linuxWants {
		got := ExpandFor(b.Candidates[Linux][i], Linux)
		if filepath.ToSlash(got) != filepath.ToSlash(want) {
			t.Fatalf("linux devin cli candidate %d=%q want %q", i, got, want)
		}
	}
	win := ExpandFor(b.Candidates[Win32][0], Win32)
	if strings.Contains(win, "/") || !strings.HasSuffix(win, `AppData\Roaming\devin\cli`) {
		t.Fatalf("win32 devin cli path wrong: %q", win)
	}
	dataDir := t.TempDir()
	t.Setenv("DEVIN_DATA_DIR", dataDir)
	got := ExpandFor(b.Candidates[Linux][0], Linux)
	if want := filepath.Join(dataDir, "cli"); filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("devin data dir cli=%q want %q", got, want)
	}
	got = ExpandFor(b.Candidates[Darwin][0], Darwin)
	if want := filepath.Join(dataDir, "cli"); filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("darwin devin data dir cli=%q want %q", got, want)
	}
	t.Setenv("DEVIN_DATA_DIR", "")
	xdg := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdg)
	for _, o := range []OS{Darwin, Linux} {
		got = ExpandFor(b.Candidates[o][0], o)
		if want := filepath.Join(xdg, "devin", "cli"); filepath.ToSlash(got) != filepath.ToSlash(want) {
			t.Fatalf("%s xdg devin cli=%q want %q", o, got, want)
		}
	}
	t.Setenv("XDG_DATA_HOME", "")
	sessionsDir := t.TempDir()
	t.Setenv("DEVIN_SESSIONS_DIR", sessionsDir)
	for _, o := range []OS{Darwin, Linux} {
		got = ExpandFor(b.Candidates[o][0], o)
		if want := filepath.Join(sessionsDir, "cli"); filepath.ToSlash(got) != filepath.ToSlash(want) {
			t.Fatalf("%s devin sessions dir override=%q want %q", o, got, want)
		}
	}
}

func TestJunieSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("JUNIE_HOME", "")
	b := Find("junie.sessions")
	if b == nil {
		t.Fatal("junie.sessions bundle missing")
	}
	for _, o := range []OS{Darwin, Linux} {
		got := ExpandFor(b.Candidates[o][0], o)
		want := filepath.Join(home, ".junie", "sessions")
		if filepath.ToSlash(got) != filepath.ToSlash(want) {
			t.Fatalf("%s default junie sessions=%q want %q", o, got, want)
		}
	}
	win := ExpandFor(b.Candidates[Win32][0], Win32)
	if strings.Contains(win, "/") || !strings.HasSuffix(win, `.junie\sessions`) {
		t.Fatalf("win32 junie sessions path wrong: %q", win)
	}
	custom := t.TempDir()
	t.Setenv("JUNIE_HOME", custom)
	got := ExpandFor(b.Candidates[Linux][0], Linux)
	if want := filepath.Join(custom, "sessions"); filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("junie home sessions=%q want %q", got, want)
	}
}

func TestAuggieRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AUGMENT_HOME", "")
	t.Setenv("AUGGIE_CODING_AGENT_DIR", "")
	v2 := Find("auggie.sessions-v2")
	legacy := Find("auggie.sessions")
	if v2 == nil || legacy == nil {
		t.Fatal("auggie path bundles missing")
	}
	for _, o := range []OS{Darwin, Linux} {
		gotV2 := ExpandFor(v2.Candidates[o][0], o)
		wantV2 := filepath.Join(home, ".augment", "sessions-v2")
		if filepath.ToSlash(gotV2) != filepath.ToSlash(wantV2) {
			t.Fatalf("%s default auggie v2 sessions=%q want %q", o, gotV2, wantV2)
		}
		gotLegacy := ExpandFor(legacy.Candidates[o][0], o)
		wantLegacy := filepath.Join(home, ".augment", "sessions")
		if filepath.ToSlash(gotLegacy) != filepath.ToSlash(wantLegacy) {
			t.Fatalf("%s default auggie legacy sessions=%q want %q", o, gotLegacy, wantLegacy)
		}
	}
	win := ExpandFor(v2.Candidates[Win32][0], Win32)
	if strings.Contains(win, "/") || !strings.HasSuffix(win, `.augment\sessions-v2`) {
		t.Fatalf("win32 auggie v2 sessions path wrong: %q", win)
	}
	winLegacy := ExpandFor(legacy.Candidates[Win32][0], Win32)
	if strings.Contains(winLegacy, "/") || !strings.HasSuffix(winLegacy, `.augment\sessions`) {
		t.Fatalf("win32 auggie legacy sessions path wrong: %q", winLegacy)
	}
	augHome := t.TempDir()
	t.Setenv("AUGMENT_HOME", augHome)
	got := ExpandFor(v2.Candidates[Linux][0], Linux)
	if want := filepath.Join(augHome, "sessions-v2"); filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("auggie home v2 path=%q want %q", got, want)
	}
	got = ExpandFor(legacy.Candidates[Linux][0], Linux)
	if want := filepath.Join(augHome, "sessions"); filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("auggie home legacy path=%q want %q", got, want)
	}
	agentDir := t.TempDir()
	t.Setenv("AUGGIE_CODING_AGENT_DIR", agentDir)
	got = ExpandFor(v2.Candidates[Linux][0], Linux)
	if want := filepath.Join(agentDir, "sessions-v2"); filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("auggie coding agent v2 path=%q want %q", got, want)
	}
}

func TestFactoryDroidSessionsRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("FACTORY_HOME", "")
	t.Setenv("FACTORY_HOME_OVERRIDE", "")
	b := Find("factory-droid.sessions")
	if b == nil {
		t.Fatal("factory-droid.sessions bundle missing")
	}
	for _, o := range []OS{Darwin, Linux} {
		got := ExpandFor(b.Candidates[o][0], o)
		want := filepath.Join(home, ".factory", "sessions")
		if filepath.ToSlash(got) != filepath.ToSlash(want) {
			t.Fatalf("%s default factory-droid sessions=%q want %q", o, got, want)
		}
	}
	win := ExpandFor(b.Candidates[Win32][0], Win32)
	if strings.Contains(win, "/") || !strings.HasSuffix(win, `.factory\sessions`) {
		t.Fatalf("win32 factory-droid sessions path wrong: %q", win)
	}
	override := t.TempDir()
	t.Setenv("FACTORY_HOME_OVERRIDE", override)
	got := ExpandFor(b.Candidates[Linux][0], Linux)
	want := filepath.Join(override, ".factory", "sessions")
	if filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("factory-droid override path=%q want %q", got, want)
	}
	t.Setenv("FACTORY_HOME_OVERRIDE", "")
	factoryHome := t.TempDir()
	t.Setenv("FACTORY_HOME", factoryHome)
	got = ExpandFor(b.Candidates[Linux][0], Linux)
	want = filepath.Join(factoryHome, "sessions")
	if filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("factory-droid home path=%q want %q", got, want)
	}
}

func TestKimiCodeStateRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("KIMI_CODE_HOME", "")
	b := Find("kimi-code.state")
	if b == nil {
		t.Fatal("kimi-code.state bundle missing")
	}
	for _, o := range []OS{Darwin, Linux} {
		got := ExpandFor(b.Candidates[o][0], o)
		want := filepath.Join(home, ".kimi-code")
		if filepath.ToSlash(got) != filepath.ToSlash(want) {
			t.Fatalf("%s default kimi-code state=%q want %q", o, got, want)
		}
	}
	win := ExpandFor(b.Candidates[Win32][0], Win32)
	if strings.Contains(win, "/") || !strings.HasSuffix(win, `.kimi-code`) {
		t.Fatalf("win32 kimi-code state path wrong: %q", win)
	}
	custom := t.TempDir()
	t.Setenv("KIMI_CODE_HOME", custom)
	got := ExpandFor(b.Candidates[Linux][0], Linux)
	if filepath.ToSlash(got) != filepath.ToSlash(custom) {
		t.Fatalf("kimi-code state override=%q want %q", got, custom)
	}
}

func TestOpenClawStateRegistryCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPENCLAW_STATE_DIR", "")
	t.Setenv("OPENCLAW_HOME", "")
	b := Find("openclaw.state")
	if b == nil {
		t.Fatal("openclaw.state bundle missing")
	}
	for _, o := range []OS{Darwin, Linux} {
		got := ExpandFor(b.Candidates[o][0], o)
		want := filepath.Join(home, ".openclaw")
		if filepath.ToSlash(got) != filepath.ToSlash(want) {
			t.Fatalf("%s default openclaw state=%q want %q", o, got, want)
		}
		legacy := ExpandFor(b.Candidates[o][1], o)
		wantLegacy := filepath.Join(home, ".clawdbot")
		if filepath.ToSlash(legacy) != filepath.ToSlash(wantLegacy) {
			t.Fatalf("%s legacy openclaw state=%q want %q", o, legacy, wantLegacy)
		}
	}
	win := ExpandFor(b.Candidates[Win32][0], Win32)
	if strings.Contains(win, "/") || !strings.HasSuffix(win, `.openclaw`) {
		t.Fatalf("win32 openclaw state path wrong: %q", win)
	}
	ocHome := t.TempDir()
	t.Setenv("OPENCLAW_HOME", ocHome)
	got := ExpandFor(b.Candidates[Linux][0], Linux)
	want := filepath.Join(ocHome, ".openclaw")
	if filepath.ToSlash(got) != filepath.ToSlash(want) {
		t.Fatalf("openclaw home path=%q want %q", got, want)
	}
	state := t.TempDir()
	t.Setenv("OPENCLAW_STATE_DIR", state)
	got = ExpandFor(b.Candidates[Linux][0], Linux)
	if filepath.ToSlash(got) != filepath.ToSlash(state) {
		t.Fatalf("openclaw state override=%q want %q", got, state)
	}
}

func TestVscodeFamilyMatrix(t *testing.T) {
	m := vscodeFamilyExtTasks([]string{"ext.a", "ext.b"})
	// 5 editors × 2 extensions; Windows has both AppData variants.
	if len(m[Darwin]) != 10 || len(m[Linux]) != 10 || len(m[Win32]) != 20 {
		t.Fatalf("matrix sizes wrong: %d/%d/%d", len(m[Darwin]), len(m[Linux]), len(m[Win32]))
	}
}
