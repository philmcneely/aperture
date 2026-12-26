package capabilities

import "testing"

func TestRegistryIsConsistent(t *testing.T) {
	list := All()
	if len(list) < 21 {
		t.Fatalf("expected at least 21 supported static surfaces, got %d", len(list))
	}
	seen := map[string]bool{}
	live := map[string]bool{}
	managed := 0
	forensic := 0
	preAction := 0
	for _, s := range list {
		if s.Agent == "" {
			t.Fatal("surface has empty agent")
		}
		if seen[s.Agent] {
			t.Fatalf("duplicate capability entry: %s", s.Agent)
		}
		seen[s.Agent] = true
		if s.Forensic {
			forensic++
		}
		if !s.Forensic && !s.LiveCapture {
			t.Fatalf("%s: every surface must offer forensic or live capture", s.Agent)
		}
		if s.PreAction && !s.LiveCapture {
			t.Fatalf("%s: pre-action support requires live capture", s.Agent)
		}
		if s.PreAction {
			preAction++
			if s.Enforcement != EnforcementTrustGated {
				t.Fatalf("%s: pre-action must be trust-gated", s.Agent)
			}
			if len(s.TrustGates) == 0 {
				t.Fatalf("%s: pre-action must declare trust gates", s.Agent)
			}
		}
		if s.LiveCapture {
			live[s.Agent] = true
		}
		if s.Managed {
			managed++
			if !s.LiveCapture {
				t.Fatalf("%s: managed scope requires live capture", s.Agent)
			}
		}
		if len(s.OS) != 3 {
			t.Fatalf("%s: expected darwin/linux/windows declarations", s.Agent)
		}
		for _, osName := range s.OS {
			switch s.OSVerification[osName] {
			case Verified, Partial, Unverified:
			default:
				t.Fatalf("%s: invalid OS verification for %s: %q", s.Agent, osName, s.OSVerification[osName])
			}
		}
		if len(s.Labels) == 0 {
			t.Fatalf("%s: labels must be populated", s.Agent)
		}
	}
	for _, want := range []string{
		"claude-code", "codex", "gemini-cli", "opencode", "cursor", "cursor-cli", "copilot-cli", "vscode",
		"qwen-code", "windsurf", "cline", "cline-standalone", "kimi-code", "pi", "openclaw", "goose", "factory-droid", "kiro", "openhands", "amp", "kilo", "crush", "auggie", "devin-cli", "junie", "grok-build", "antigravity", "muse-code", "hermes", "zcode", "vibe", "codebuddy", "codewhale", "trae", "jcode", "minimax-code", "iflow-cli", "freehand", "tau", "open-interpreter", "mimo-code", "letta-code", "reasonix", "deepseek-harness", "qoder", "omp",
	} {
		if !live[want] {
			t.Fatalf("%s must declare live capture", want)
		}
	}
	if len(live) != 46 {
		t.Fatalf("expected forty-six live-capable agents, got %d", len(live))
	}
	if managed != 8 {
		t.Fatalf("expected eight managed-capable agents, got %d", managed)
	}
	if preAction != 46 {
		t.Fatalf("expected forty-six pre-action agents, got %d", preAction)
	}
	if forensic < 55 {
		t.Fatalf("expected at least 55 forensic surfaces, got %d", forensic)
	}
}

func TestLookupReturnsDefensiveCopy(t *testing.T) {
	s, ok := Lookup("codex")
	if !ok || !s.Forensic || !s.LiveCapture {
		t.Fatalf("codex capability missing: %+v", s)
	}
	s.OS[0] = "mutated"
	s.OSVerification["darwin"] = "mutated"
	s.Labels[0] = "mutated"
	again, _ := Lookup("codex")
	if again.OS[0] == "mutated" || again.OSVerification["darwin"] == "mutated" || again.Labels[0] == "mutated" {
		t.Fatal("Lookup exposed registry slices/maps")
	}
	if _, ok := Lookup("not-an-agent"); ok {
		t.Fatal("unknown agent must not resolve")
	}
}

func TestSummaryAndLabels(t *testing.T) {
	sum := Summarize()
	if sum.Surfaces != len(All()) || sum.Live != 46 || sum.Managed != 8 || sum.PreAction != 46 {
		t.Fatalf("summary mismatch: %+v", sum)
	}
	codex, _ := Lookup("codex")
	labels := map[string]bool{}
	for _, l := range codex.Labels {
		labels[l] = true
	}
	for _, want := range []string{"parser-backed", "live", "enforceable", "trust-gated", "windows-partial"} {
		if !labels[want] {
			t.Fatalf("codex missing label %q in %v", want, codex.Labels)
		}
	}
	claude, _ := Lookup("claude-code")
	claudeLabels := map[string]bool{}
	for _, l := range claude.Labels {
		claudeLabels[l] = true
	}
	if !claudeLabels["managed"] || !claudeLabels["trust-gated"] {
		t.Fatalf("claude-code labels incomplete: %v", claude.Labels)
	}
	windsurf, _ := Lookup("windsurf")
	for _, l := range windsurf.Labels {
		if l == "unsupported" {
			t.Fatalf("windsurf now has parser-backed coverage: %v", windsurf.Labels)
		}
	}
	hermes, _ := Lookup("hermes")
	if !hermes.Forensic || len(hermes.Unsupported) != 0 {
		t.Fatalf("hermes now declares parser-backed coverage: %+v", hermes)
	}
	cursorCLI, _ := Lookup("cursor-cli")
	if !cursorCLI.LiveCapture || !cursorCLI.PreAction || cursorCLI.HookAdapter != "cursor" ||
		len(cursorCLI.Unsupported) != 0 || cursorCLI.Managed {
		t.Fatalf("cursor-cli should share the Cursor hook adapter as a live/pre-action, non-managed surface: %+v", cursorCLI)
	}
	cline, _ := Lookup("cline")
	if !cline.LiveCapture || !cline.PreAction {
		t.Fatalf("cline now declares live + pre-action coverage: %+v", cline)
	}
	deferredSurface := surface("sample", true, false, false, false, Unverified).withDeferred("live")
	hasDeferred := false
	for _, l := range labelsFor(deferredSurface) {
		if l == "deferred" {
			hasDeferred = true
		}
	}
	if !hasDeferred {
		t.Fatalf("deferred surface must carry deferred label: %v", labelsFor(deferredSurface))
	}
}
