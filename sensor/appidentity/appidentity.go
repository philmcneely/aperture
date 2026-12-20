// Package appidentity reads which account each AI app is signed into —
// IDENTITY metadata only (email/org/plan), never tokens or secret://
// material. Best-effort, side-effect free; unreadable sources skipped.
//
// Sources:
//   - Cursor: state.vscdb ItemTable cursorAuth/* (excluding *Token keys)
//   - Codex:  ~/.codex/auth.json id_token JWT claims (email only)
//   - Gemini: ~/.gemini/google_accounts.json
//   - Qwen:   ~/.qwen/google_accounts.json / oauth_creds id_token
package appidentity

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

// Scan returns app-account observations for this machine.
func Scan() []contract.AppAccount {
	var out []contract.AppAccount
	if a := cursorAccount(); a != nil {
		out = append(out, *a)
	}
	home, _ := os.UserHomeDir()
	for _, src := range []struct {
		app  string
		path string
	}{
		{"codex", filepath.Join(home, ".codex", "auth.json")},
		{"gemini-cli", filepath.Join(home, ".gemini", "google_accounts.json")},
		{"qwen-code", filepath.Join(home, ".qwen", "google_accounts.json")},
		{"qwen-code", filepath.Join(home, ".qwen", "oauth_creds.json")},
	} {
		if a := jsonAccount(src.app, src.path); a != nil {
			out = append(out, *a)
		}
	}
	return out
}

func cursorAccount() *contract.AppAccount {
	dbPath := paths.Resolve("cursor.globalStorage")
	if dbPath == "" {
		return nil
	}
	db, cleanup, err := sqlitesafe.Open(dbPath, sqlitesafe.DefaultOptions())
	if err != nil {
		return nil
	}
	defer cleanup()
	// Explicitly exclude token keys — identity fields only.
	rows, err := db.Query(`SELECT key, value FROM ItemTable WHERE key LIKE 'cursorAuth/%' AND key NOT LIKE '%Token' LIMIT 50`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	kv := map[string]string{}
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil {
			kv[k] = v
		}
	}
	email := strings.Trim(kv["cursorAuth/cachedEmail"], `"`)
	if email == "" || !strings.Contains(email, "@") {
		return nil
	}
	return &contract.AppAccount{
		App:          "cursor",
		AccountEmail: redact.Cap(email, 200),
		Plan:         redact.Cap(strings.Trim(kv["cursorAuth/stripeMembershipType"], `"`), 50),
		Source:       dbPath,
	}
}

// jsonAccount extracts an email from account JSON or an id_token JWT's
// claim payload (decode only — no signature check needed for identity
// metadata; the token itself is never stored or shipped).
func jsonAccount(app, path string) *contract.AppAccount {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 1024*1024 {
		return nil
	}
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	email := ""
	// Direct fields.
	for _, k := range []string{"email", "active_account", "account"} {
		if s, ok := doc[k].(string); ok && strings.Contains(s, "@") {
			email = s
			break
		}
	}
	// google_accounts.json: [{"email": …}] array shape handled separately.
	if email == "" {
		var arr []map[string]any
		if json.Unmarshal(data, &arr) == nil && len(arr) > 0 {
			if s, ok := arr[0]["email"].(string); ok {
				email = s
			}
		}
	}
	// id_token JWT claims.
	if email == "" {
		if tok, ok := doc["id_token"].(string); ok {
			parts := strings.Split(tok, ".")
			if len(parts) == 3 {
				if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
					var claims map[string]any
					if json.Unmarshal(raw, &claims) == nil {
						if s, ok := claims["email"].(string); ok {
							email = s
						}
					}
				}
			}
		}
	}
	if email == "" || !strings.Contains(email, "@") {
		return nil
	}
	return &contract.AppAccount{
		App:          app,
		AccountEmail: redact.Cap(email, 200),
		Source:       path,
	}
}
