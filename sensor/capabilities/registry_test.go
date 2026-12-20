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
	}
	for _, want := range []string{"claude-code", "codex", "gemini-cli", "opencode", "cursor", "copilot-cli", "vscode", "qwen-code", "windsurf"} {
		if !live[want] {
			t.Fatalf("%s must declare live capture", want)
		}
	}
	if len(live) != 9 {
		t.Fatalf("expected nine live-capable agents, got %d", len(live))
	}
	if managed != 7 {
		t.Fatalf("expected seven managed-capable agents, got %d", managed)
	}
	if forensic < 24 {
		t.Fatalf("expected at least 24 forensic surfaces, got %d", forensic)
	}
}

func TestLookupReturnsDefensiveCopy(t *testing.T) {
	s, ok := Lookup("codex")
	if !ok || !s.Forensic || !s.LiveCapture {
		t.Fatalf("codex capability missing: %+v", s)
	}
	s.OS[0] = "mutated"
	again, _ := Lookup("codex")
	if again.OS[0] == "mutated" {
		t.Fatal("Lookup exposed registry slice")
	}
	if _, ok := Lookup("not-an-agent"); ok {
		t.Fatal("unknown agent must not resolve")
	}
}
