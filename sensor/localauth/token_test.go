package localauth

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnsureCreatesPrivateIdempotentToken(t *testing.T) {
	home := t.TempDir()
	path := DefaultPath(home)
	token, err := Ensure(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 64 {
		t.Fatalf("expected 64-hex token, got %d chars", len(token))
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(filepath.Dir(path)); info.Mode().Perm() != 0o700 {
			t.Fatalf("token dir mode=%o want 700", info.Mode().Perm())
		}
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Fatalf("token file mode=%o want 600", info.Mode().Perm())
		}
	}
	again, err := Ensure(path)
	if err != nil || again != token {
		t.Fatalf("Ensure must reuse existing token: err=%v same=%v", err, again == token)
	}
	loaded, err := Read(path)
	if err != nil || loaded != token {
		t.Fatalf("Read mismatch: %v", err)
	}
}

func TestRejectInsecurePermissionsAndSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission semantics")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("secret-token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil {
		t.Fatal("world-readable token must be rejected")
	}
	if _, err := Ensure(path); err == nil {
		t.Fatal("Ensure must not silently replace insecure token")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link); err == nil {
		t.Fatal("symlink token path must be rejected")
	}
}

func TestWriteAndEnvOverride(t *testing.T) {
	home := t.TempDir()
	override := filepath.Join(t.TempDir(), "custom.token")
	t.Setenv(TokenFileEnv, override)
	if got := ResolvePath(home); got != override {
		t.Fatalf("ResolvePath=%q want %q", got, override)
	}
	if err := Write(override, "operator-token-123"); err != nil {
		t.Fatal(err)
	}
	got, err := Read(override)
	if err != nil || got != "operator-token-123" {
		t.Fatalf("Read=%q err=%v", got, err)
	}
	if err := Write(override, "bad token\nline"); err == nil {
		t.Fatal("whitespace/newline token must be rejected")
	}
	if !strings.HasPrefix(DefaultPath(home), home) {
		t.Fatal("default token path must stay under home")
	}
}
