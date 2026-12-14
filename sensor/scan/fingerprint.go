// Supply-chain fingerprinting (plan G): sha256 of skill/hook/MCP-server
// content so silent modification between scans becomes a finding.
// HASH ONLY — content never ships. Bounded reads; unreadable = no hash.
package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"strings"
)

const maxHashBytes = 4 << 20 // 4 MB cap per file

// fileHash returns sha256 hex of a file, or "" when unreadable/too big.
func fileHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() || st.Size() > maxHashBytes {
		return ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashBytes)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// resolveBinary finds the executable a command name refers to and
// fingerprints it. Only plain command names are resolved — never
// executes anything. Shell wrappers (npx/python -m …) resolve to the
// wrapper binary, which is still a meaningful provenance anchor.
func resolveBinary(command string) (string, string) {
	name := strings.TrimSpace(command)
	if name == "" || strings.ContainsAny(name, "|;&$`") {
		return "", ""
	}
	// First token only (args are not part of the binary identity).
	if i := strings.IndexAny(name, " \t"); i >= 0 {
		name = name[:i]
	}
	var path string
	if strings.ContainsRune(name, os.PathSeparator) {
		if st, err := os.Stat(name); err == nil && !st.IsDir() {
			path = name
		}
	} else if p, err := exec.LookPath(name); err == nil {
		path = p
	}
	if path == "" {
		return "", ""
	}
	return path, fileHash(path)
}

// hookScriptHash fingerprints a hook's local script file when the
// command references one directly (path token ending in a script
// extension). Inline commands hash nothing — the redacted command text
// is already part of the hook's identity.
func hookScriptHash(cmd string) string {
	for _, tok := range strings.Fields(cmd) {
		tok = strings.Trim(tok, `"'`)
		if !strings.ContainsRune(tok, os.PathSeparator) && !strings.HasPrefix(tok, ".") {
			continue
		}
		switch {
		case strings.HasSuffix(tok, ".sh"), strings.HasSuffix(tok, ".py"),
			strings.HasSuffix(tok, ".js"), strings.HasSuffix(tok, ".mjs"),
			strings.HasSuffix(tok, ".ts"), strings.HasSuffix(tok, ".rb"):
			if h := fileHash(tok); h != "" {
				return h
			}
		}
	}
	return ""
}
