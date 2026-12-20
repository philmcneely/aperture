// Package localauth manages the per-user credential shared by the loopback
// enforcement endpoint and installed agent hooks. Raw values stay in a
// 0600 file and are never embedded in agent configuration.
package localauth

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	TokenFileEnv = "APERTURE_ENFORCE_TOKEN_FILE"
	maxTokenLen  = 512
)

// DefaultPath is ~/.aperture/enforce.token.
func DefaultPath(home string) string {
	return filepath.Join(home, ".aperture", "enforce.token")
}

// ResolvePath applies APERTURE_ENFORCE_TOKEN_FILE when set.
func ResolvePath(home string) string {
	if override := strings.TrimSpace(os.Getenv(TokenFileEnv)); override != "" {
		return override
	}
	return DefaultPath(home)
}

// Read loads a token file. Unix permissions must not grant group/other bits,
// and symlinks are refused so a hook cannot be redirected to another file.
func Read(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("export token file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("local auth token file must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("local auth token file must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("local auth token file permissions must be 0600 (or stricter)")
	}
	if info.Size() > maxTokenLen+2 {
		return "", fmt.Errorf("local auth token file is too large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read local auth token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if err := validate(token); err != nil {
		return "", err
	}
	return token, nil
}

func validate(token string) error {
	if token == "" {
		return fmt.Errorf("local auth token must not be empty")
	}
	if len(token) > maxTokenLen {
		return fmt.Errorf("local auth token exceeds %d bytes", maxTokenLen)
	}
	for _, r := range token {
		if r < 0x21 || r == 0x7f {
			return fmt.Errorf("local auth token must be a single non-whitespace line")
		}
	}
	return nil
}

// Ensure returns the existing token or atomically creates a new random token
// with directory mode 0700 and file mode 0600.
func Ensure(path string) (string, error) {
	if token, err := Read(path); err == nil {
		return token, nil
	} else if _, statErr := os.Lstat(path); statErr == nil {
		// The file exists but is insecure or malformed: never silently replace it.
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("create local auth directory: %w", err)
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate local auth token: %w", err)
	}
	token := hex.EncodeToString(buf)
	if err := writeExclusive(path, token); err != nil {
		// A concurrent installer may have won the race; read its value.
		if existing, readErr := Read(path); readErr == nil {
			return existing, nil
		}
		return "", err
	}
	return token, nil
}

func writeExclusive(path, token string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create local auth token: %w", err)
	}
	if _, err := f.WriteString(token + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write local auth token: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close local auth token: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("chmod local auth token: %w", err)
		}
	}
	return nil
}

// Write stores an operator-supplied token atomically with mode 0600. This
// supports environments that still provide a legacy token value; hooks and
// the enforcement daemon consume only the resulting file.
func Write(path, token string) error {
	token = strings.TrimSpace(token)
	if err := validate(token); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("local auth token file must not be a symlink")
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create local auth directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".enforce-token-*")
	if err != nil {
		return fmt.Errorf("create local auth temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(token + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install local auth token: %w", err)
	}
	return nil
}
