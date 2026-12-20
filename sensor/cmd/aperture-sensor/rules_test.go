package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
	"github.com/aperture-security/aperture/sensor/rules"
	"github.com/aperture-security/aperture/sensor/state"
)

func setupRuleSyncEnv(t *testing.T) (seed []byte, bundleGen2 []byte, pubB64 string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APERTURE_STATE_DIR", filepath.Join(home, ".aperture"))
	seed = make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	kp, err := apcrypto.GenerateSignKeyFromSeed(apcrypto.MLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 = base64.StdEncoding.EncodeToString(kp.PublicBytes())
	t.Setenv("APERTURE_POLICY_SIGNING_PUBLIC", pubB64)
	cat, err := rules.LoadCatalog(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := rules.SignBundle(seed, 2, "2026-12-20T10:00:00Z", cat.Rules)
	if err != nil {
		t.Fatal(err)
	}
	bundleGen2 = raw
	return seed, bundleGen2, pubB64
}

func TestRulesSyncVerifiesPersistsAndRejectsRollback(t *testing.T) {
	seed, gen2, _ := setupRuleSyncEnv(t)
	var current []byte
	var status = http.StatusOK
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/rules/catalog/bundle" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		body := append([]byte(nil), current...)
		code := status
		mu.Unlock()
		if code == http.StatusNotFound {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	// No active catalog (404) is a safe no-op.
	mu.Lock()
	status = http.StatusNotFound
	mu.Unlock()
	if err := cmdRulesSync([]string{"--server", srv.URL, "--token", "tok", "--json"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(syncedRuleBundlePath()); !os.IsNotExist(err) {
		t.Fatal("404 sync must not write bundle file")
	}

	// Apply signed generation 2.
	mu.Lock()
	status = http.StatusOK
	current = gen2
	mu.Unlock()
	if err := cmdRulesSync([]string{"--server", srv.URL, "--token", "tok", "--json"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(syncedRuleBundlePath())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("synced bundle permissions not private: %v", info.Mode().Perm())
	}
	st, err := state.Open(stateDir())
	if err != nil {
		t.Fatal(err)
	}
	gen, digest, err := st.RuleCatalogState()
	st.Close()
	if err != nil || gen != 2 || len(digest) != 128 {
		t.Fatalf("state not persisted: %d %q %v", gen, digest, err)
	}

	// Effective catalog now loads the signed bundle.
	cat, err := effectiveCatalog(nil, false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !cat.Signed || cat.Generation != 2 || cat.Digest != digest || len(cat.Rules) == 0 {
		t.Fatalf("signed effective catalog wrong: %+v", cat)
	}

	// Same generation/digest is idempotent (unchanged); file restored if removed.
	if err := cmdRulesSync([]string{"--server", srv.URL, "--token", "tok"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(syncedRuleBundlePath()); err != nil {
		t.Fatal(err)
	}
	if err := cmdRulesSync([]string{"--server", srv.URL, "--token", "tok"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(syncedRuleBundlePath()); err != nil {
		t.Fatalf("same generation should restore missing bundle file: %v", err)
	}

	// Older generation is rejected as rollback.
	cat2, _ := rules.LoadCatalog(nil, false)
	_, gen1, err := rules.SignBundle(seed, 1, "2026-12-19T10:00:00Z", cat2.Rules)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	current = gen1
	mu.Unlock()
	if err := cmdRulesSync([]string{"--server", srv.URL, "--token", "tok"}); err == nil {
		t.Fatal("stale-generation rollback must fail")
	}

	// Tampered bundle fails verification before persistence.
	mu.Lock()
	var tampered map[string]any
	_ = json.Unmarshal(gen2, &tampered)
	tampered["generation"] = float64(9)
	current, _ = json.Marshal(tampered)
	mu.Unlock()
	if err := cmdRulesSync([]string{"--server", srv.URL, "--token", "tok"}); err == nil {
		t.Fatal("tampered signed bundle must fail")
	}
	if err := cmdRulesSync([]string{"--server", srv.URL, "--token", "wrong"}); err == nil {
		t.Fatal("unauthorized sync must fail")
	}
}

func TestRulesBundleFlagAndEffectiveCatalogDiagnostics(t *testing.T) {
	_, gen2, _ := setupRuleSyncEnv(t)
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := rules.WriteBundleFile(path, gen2); err != nil {
		t.Fatal(err)
	}
	var rf ruleFlags
	rf.bundleFile = path
	rf.jsonOut = true
	cat, engine, err := rf.load()
	if err != nil {
		t.Fatal(err)
	}
	if !cat.Signed || cat.Generation != 2 || len(engine.EnabledIDs()) == 0 {
		t.Fatalf("explicit bundle load failed: %+v", cat)
	}
	diag := describeCatalog(cat)
	raw, _ := json.Marshal(diag)
	if string(raw) == "" || diag.EffectiveEnforcement == "" {
		t.Fatalf("diagnostics missing: %+v", diag)
	}
	// Bad bundle file fails closed.
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"format":"aperture-rule-bundle-v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rf.bundleFile = bad
	if _, _, err := rf.load(); err == nil {
		t.Fatal("malformed bundle must fail closed")
	}
	// Synced bundle auto-loads in effectiveCatalog.
	if err := rules.WriteBundleFile(syncedRuleBundlePath(), gen2); err != nil {
		t.Fatal(err)
	}
	synced, err := effectiveCatalog(nil, false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !synced.Signed || synced.Generation != 2 {
		t.Fatalf("synced bundle not auto-loaded: %+v", synced)
	}
}
