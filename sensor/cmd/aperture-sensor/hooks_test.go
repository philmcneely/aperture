package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/hooksinstall"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdout-*")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = old }()
	fnErr := fn()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data), fnErr
}

func TestHooksJSONOutputIsPureJSON(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings.json")
	tokenFile := filepath.Join(dir, "enforce.token")
	t.Setenv("APERTURE_ENFORCE_TOKEN", "")

	out, err := captureStdout(t, func() error {
		return cmdHooks([]string{
			"install", "--tool", "claude", "--settings", settings,
			"--token-file", tokenFile, "--json",
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var installed struct {
		Changes []hooksinstall.Change `json:"changes"`
		DryRun  bool                  `json:"dryRun"`
	}
	if err := json.Unmarshal([]byte(out), &installed); err != nil {
		t.Fatalf("install --json must emit pure JSON: %v\n%s", err, out)
	}
	if len(installed.Changes) != 1 || installed.Changes[0].Adapter != "claude" || !installed.Changes[0].Changed {
		t.Fatalf("unexpected install JSON: %+v", installed)
	}

	out, err = captureStdout(t, func() error {
		return cmdHooks([]string{
			"status", "--tool", "claude", "--settings", settings,
			"--token-file", tokenFile, "--json",
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		Statuses []hooksinstall.Status `json:"statuses"`
	}
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatalf("status --json must emit pure JSON: %v\n%s", err, out)
	}
	if len(status.Statuses) != 1 || !status.Statuses[0].Installed || status.Statuses[0].Adapter != "claude" {
		t.Fatalf("unexpected status JSON: %+v", status)
	}

	out, err = captureStdout(t, func() error {
		return cmdHooks([]string{
			"uninstall", "--tool", "claude", "--settings", settings,
			"--token-file", tokenFile, "--json",
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var removed struct {
		Changes []hooksinstall.Change `json:"changes"`
	}
	if err := json.Unmarshal([]byte(out), &removed); err != nil {
		t.Fatalf("uninstall --json must emit pure JSON: %v\n%s", err, out)
	}
	if len(removed.Changes) != 1 || !removed.Changes[0].Changed {
		t.Fatalf("unexpected uninstall JSON: %+v", removed)
	}
}

func TestHooksJSONSuppressesLegacyMigrationNote(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings.json")
	tokenFile := filepath.Join(dir, "nested", "enforce.token")
	t.Setenv("APERTURE_ENFORCE_TOKEN", "legacy-secret-token")
	out, err := captureStdout(t, func() error {
		return cmdHooks([]string{
			"install", "--tool", "claude", "--settings", settings,
			"--token-file", tokenFile, "--json",
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var installed struct {
		Changes []hooksinstall.Change `json:"changes"`
	}
	if err := json.Unmarshal([]byte(out), &installed); err != nil {
		t.Fatalf("migrating install --json must emit pure JSON: %v\n%s", err, out)
	}
	if strings.Contains(out, "migrated") || strings.Contains(out, "legacy-secret-token") {
		t.Fatalf("JSON output leaked human migration note or secret: %s", out)
	}
	if len(installed.Changes) != 1 || !installed.Changes[0].Changed {
		t.Fatalf("unexpected migration install JSON: %+v", installed)
	}
}

func TestHooksHumanOutputUnchanged(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings.json")
	tokenFile := filepath.Join(dir, "enforce.token")
	t.Setenv("APERTURE_ENFORCE_TOKEN", "")

	out, err := captureStdout(t, func() error {
		return cmdHooks([]string{
			"install", "--tool", "claude", "--settings", settings,
			"--token-file", tokenFile,
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "installed: claude ->") {
		t.Fatalf("human install output missing: %s", out)
	}
	out, err = captureStdout(t, func() error {
		return cmdHooks([]string{
			"status", "--tool", "claude", "--settings", settings,
			"--token-file", tokenFile,
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "claude") || !strings.Contains(out, "installed") {
		t.Fatalf("human status output missing: %s", out)
	}
}

func TestHooksAllAdaptersCLIJSONLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APERTURE_ENFORCE_TOKEN", "")
	tokenFile := filepath.Join(home, "enforce.token")

	out, err := captureStdout(t, func() error {
		return cmdHooks([]string{"install", "--tool", "all", "--token-file", tokenFile, "--json"})
	})
	if err != nil {
		t.Fatal(err)
	}
	var installed struct {
		Changes []hooksinstall.Change `json:"changes"`
	}
	if err := json.Unmarshal([]byte(out), &installed); err != nil {
		t.Fatalf("all-adapter install --json must emit pure JSON: %v\n%s", err, out)
	}
	if len(installed.Changes) != 43 {
		t.Fatalf("expected 43 adapter changes, got %d", len(installed.Changes))
	}
	for _, change := range installed.Changes {
		if !change.Changed {
			t.Fatalf("adapter %s was not installed: %+v", change.Adapter, change)
		}
	}

	out, err = captureStdout(t, func() error {
		return cmdHooks([]string{"status", "--tool", "all", "--token-file", tokenFile, "--json"})
	})
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		Statuses []hooksinstall.Status `json:"statuses"`
	}
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatalf("all-adapter status --json must emit pure JSON: %v\n%s", err, out)
	}
	if len(status.Statuses) != 43 {
		t.Fatalf("expected 43 adapter statuses, got %d", len(status.Statuses))
	}
	for _, st := range status.Statuses {
		if !st.Installed {
			t.Fatalf("adapter %s not installed: %+v", st.Adapter, st)
		}
	}

	out, err = captureStdout(t, func() error {
		return cmdHooks([]string{"uninstall", "--tool", "all", "--token-file", tokenFile, "--json"})
	})
	if err != nil {
		t.Fatal(err)
	}
	var removed struct {
		Changes []hooksinstall.Change `json:"changes"`
	}
	if err := json.Unmarshal([]byte(out), &removed); err != nil {
		t.Fatalf("all-adapter uninstall --json must emit pure JSON: %v\n%s", err, out)
	}
	if len(removed.Changes) != 43 {
		t.Fatalf("expected 43 adapter removals, got %d", len(removed.Changes))
	}
	for _, change := range removed.Changes {
		if !change.Changed {
			t.Fatalf("adapter %s was not removed: %+v", change.Adapter, change)
		}
	}

	out, err = captureStdout(t, func() error {
		return cmdHooks([]string{"status", "--tool", "all", "--token-file", tokenFile, "--json"})
	})
	if err != nil {
		t.Fatal(err)
	}
	status.Statuses = nil
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatalf("post-uninstall status --json invalid: %v\n%s", err, out)
	}
	for _, st := range status.Statuses {
		if st.Installed {
			t.Fatalf("adapter %s still installed after uninstall: %+v", st.Adapter, st)
		}
	}
}
