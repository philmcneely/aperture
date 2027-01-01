package hooksinstall

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdapterFailureModeMetadataCompleteAndValid(t *testing.T) {
	adapters := AllAdapters()
	if len(adapters) != 45 {
		t.Fatalf("expected 45 adapters, got %d", len(adapters))
	}
	seen := map[string]bool{}
	for _, adapter := range adapters {
		info := adapter.Info()
		if seen[info.ID] {
			t.Fatalf("duplicate adapter %s", info.ID)
		}
		seen[info.ID] = true
		modes := adapterFailureModes[info.ID]
		if !validFailureModes(modes) {
			t.Fatalf("%s has invalid failure modes: %+v", info.ID, modes)
		}
		if info.HostHookFailureMode != modes.host || info.PromptHookFailureMode != modes.prompt || info.WindowsHookExecution != modes.windows {
			t.Fatalf("%s metadata not exposed by Info(): %+v", info.ID, info)
		}
		if len(failureModeAdvisories(info, "darwin")) == 0 && info.HostHookFailureMode != HostHookFailClosed && info.PromptHookFailureMode != PromptHookBlocks {
			t.Fatalf("%s missing operator advisories: %+v", info.ID, info)
		}
	}

	checks := []struct {
		id      string
		host    string
		prompt  string
		windows string
	}{
		{"claude", HostHookFailClosed, PromptHookFailOpenOutage, WindowsHookUnverified},
		{"gemini", HostHookFailOpenTimeout, PromptHookFailOpenOutage, WindowsHookUnverified},
		{"opencode", HostHookFailClosed, PromptHookUnsupported, WindowsHookUnverified},
		{"cursor", HostHookUnknown, PromptHookFailOpenOutage, WindowsHookUnverified},
		{"cline-ide", HostHookFailClosed, PromptHookFailOpenOutage, WindowsHookUnsupported},
		{"open-interpreter", HostHookReleaseDependent, PromptHookFailOpenOutage, WindowsHookUnverified},
		{"dsh", HostHookFailOpenCrash, PromptHookFailOpenOutage, WindowsHookUnverified},
	}
	for _, tc := range checks {
		info := adapterByID(t, tc.id).Info()
		if info.HostHookFailureMode != tc.host || info.PromptHookFailureMode != tc.prompt || info.WindowsHookExecution != tc.windows {
			t.Fatalf("%s failure modes = %q/%q/%q, want %q/%q/%q", tc.id,
				info.HostHookFailureMode, info.PromptHookFailureMode, info.WindowsHookExecution,
				tc.host, tc.prompt, tc.windows)
		}
	}
}

func TestFailureModeAdvisoriesCoverWindowsAndPromptGaps(t *testing.T) {
	gemini := adapterByID(t, "gemini").Info()
	got := strings.Join(failureModeAdvisories(gemini, "windows"), "; ")
	for _, want := range []string{
		"host hook timeout/crash failures are fail-open",
		"prompt-secret hook fails open on endpoint outage",
		"Windows hook execution is unverified",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("gemini advisories missing %q: %s", want, got)
		}
	}
	clineIDE := adapterByID(t, "cline-ide").Info()
	if got := strings.Join(failureModeAdvisories(clineIDE, "windows"), "; "); !strings.Contains(got, "Windows hook execution is unsupported") {
		t.Fatalf("cline-ide Windows advisory missing: %s", got)
	}
	opencode := adapterByID(t, "opencode").Info()
	if got := strings.Join(failureModeAdvisories(opencode, "linux"), "; "); !strings.Contains(got, "no prompt-secret blocking gate") {
		t.Fatalf("opencode prompt advisory missing: %s", got)
	}
	claude := adapterByID(t, "claude").Info()
	if got := strings.Join(failureModeAdvisories(claude, "darwin"), "; "); strings.Contains(got, "host hook") || !strings.Contains(got, "prompt-secret hook fails open") {
		t.Fatalf("unexpected claude advisories: %s", got)
	}
}

func TestInstalledStatusReportsAdvisoriesWithoutDegrading(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	root := t.TempDir()
	tokenFile := filepath.Join(root, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("advisory-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(root, "gemini-settings.json")
	adapter := adapterByID(t, "gemini")
	opts := InstallOptions{
		Endpoint: "http://127.0.0.1:8790", TokenFile: tokenFile,
		Scope: ScopeUser, SettingsPath: settingsPath,
	}
	if _, err := adapter.Install(root, opts); err != nil {
		t.Fatal(err)
	}
	status, err := adapter.Status(root, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Installed || status.Degraded || len(status.Warnings) != 0 {
		t.Fatalf("healthy installed hook should not be degraded: %+v", status)
	}
	joined := strings.Join(status.Advisories, "; ")
	if !strings.Contains(joined, "host hook timeout/crash failures are fail-open") {
		t.Fatalf("host failure advisory missing: %+v", status)
	}
	if !strings.Contains(joined, "prompt-secret hook fails open on endpoint outage") {
		t.Fatalf("prompt failure advisory missing: %+v", status)
	}
}
