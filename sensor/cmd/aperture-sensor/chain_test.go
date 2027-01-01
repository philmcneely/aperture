package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/chain"
	_ "modernc.org/sqlite"
)

func TestChainCLIKeygenScanCheckpointVerifyDryRun(t *testing.T) {
	home := setupRecordScanHome(t)
	t.Setenv(chain.SeedFileEnv, "")
	t.Setenv(chain.CollectorURLEnv, "")
	t.Setenv(chain.CollectorWriteTokenFileEnv, "")
	t.Setenv(chain.CollectorPublicKeyFileEnv, "")
	state := filepath.Join(home, ".aperture")
	t.Setenv("APERTURE_STATE_DIR", state)

	if err := cmdChainKeygen(nil); err != nil {
		t.Fatalf("chain keygen: %v", err)
	}
	seedPath := filepath.Join(state, chain.DefaultSeedName)
	pubPath := filepath.Join(state, chain.DefaultPublicName)
	if _, err := os.Stat(seedPath); err != nil {
		t.Fatalf("seed missing: %v", err)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(seedPath); info.Mode().Perm() != 0o600 {
			t.Fatalf("seed mode = %o", info.Mode().Perm())
		}
	}
	if _, err := os.Stat(pubPath); err != nil {
		t.Fatalf("public key missing: %v", err)
	}
	if err := cmdChainKeygen(nil); err == nil {
		t.Fatal("second keygen must refuse overwrite")
	}
	if err := cmdScan([]string{"--spool"}); err != nil {
		t.Fatalf("scan --spool with chain: %v", err)
	}
	if err := cmdChainVerify([]string{"--json"}); err != nil {
		t.Fatalf("chain verify: %v", err)
	}
	key, ledger, err := openChainLedgerRequired()
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	status, err := ledger.Status()
	if err != nil || status.Entries < 2 || status.PendingEntries != status.Entries {
		t.Fatalf("chain status after scan wrong: %+v err=%v", status, err)
	}
	if err := cmdChainCheckpoint([]string{"--json"}); err != nil {
		t.Fatal(err)
	}
	cp, _, err := ledger.EnsureCheckpoint(key, time.Now().UTC())
	if err != nil || cp == nil || cp.RowCount != status.Entries {
		t.Fatalf("checkpoint missing: %+v err=%v", cp, err)
	}
	if err := cmdChainShip([]string{"--dry-run", "--json"}); err != nil {
		t.Fatalf("dry run without collector should report cleanly: %v", err)
	}
}

func TestChainVerifyRecordsCLI(t *testing.T) {
	home := setupRecordScanHome(t)
	state := filepath.Join(home, ".aperture")
	t.Setenv("APERTURE_STATE_DIR", state)
	t.Setenv(chain.SeedFileEnv, "")
	t.Setenv(chain.CollectorURLEnv, "")
	if err := cmdChainKeygen(nil); err != nil {
		t.Fatal(err)
	}
	if err := cmdScan([]string{"--spool"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdChainVerifyRecords([]string{"--spool", "--json"}); err != nil {
		t.Fatalf("valid spool/chain verify-records failed: %v", err)
	}
	// Invalid spool content must fail verification.
	spoolDir := filepath.Join(state, "spool")
	entries, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	var segment string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "spool-") && strings.HasSuffix(entry.Name(), ".ndjson") {
			segment = filepath.Join(spoolDir, entry.Name())
			break
		}
	}
	if segment == "" {
		t.Fatal("spool segment not found")
	}
	f, err := os.OpenFile(segment, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("not-a-record\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := cmdChainVerifyRecords([]string{"--spool", "--json"}); err == nil {
		t.Fatal("corrupt spool must fail verify-records")
	}
}

func TestDoctorAndSyncSurfaceTamperedLedger(t *testing.T) {
	home := setupRecordScanHome(t)
	state := filepath.Join(home, ".aperture")
	t.Setenv("APERTURE_STATE_DIR", state)
	t.Setenv(chain.SeedFileEnv, "")
	t.Setenv(chain.CollectorURLEnv, "")
	if err := cmdChainKeygen(nil); err != nil {
		t.Fatal(err)
	}
	if err := cmdScan([]string{"--spool"}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(state, "chain.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE chain_entries SET action = 'tampered' WHERE seq = 1`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	out, err := captureStdout(t, func() error { return cmdDoctor() })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "chain: verification FAILED") {
		t.Fatalf("doctor must surface local verification failure: %s", out)
	}
	if err := cmdSync(nil); err == nil || !strings.Contains(err.Error(), "chain verify") {
		t.Fatalf("sync must surface tampered local ledger: %v", err)
	}
}

func TestChainRotateKeyCLIFlow(t *testing.T) {
	home := setupRecordScanHome(t)
	state := filepath.Join(home, ".aperture")
	t.Setenv("APERTURE_STATE_DIR", state)
	t.Setenv(chain.SeedFileEnv, "")
	t.Setenv(chain.CollectorURLEnv, "")
	t.Setenv(chain.CollectorWriteTokenFileEnv, "")
	t.Setenv(chain.CollectorPublicKeyFileEnv, "")
	if err := cmdChainKeygen(nil); err != nil {
		t.Fatal(err)
	}
	if err := cmdScan([]string{"--spool"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdChainRotateKey([]string{"--json"}); err != nil {
		t.Fatalf("rotate-key: %v", err)
	}
	if err := cmdChainVerify([]string{"--all", "--json"}); err != nil {
		t.Fatalf("verify --all after rotation: %v", err)
	}
	out, err := captureStdout(t, func() error {
		return cmdChainShip([]string{"--dry-run", "--json"})
	})
	if err != nil || !strings.Contains(out, `"archived"`) {
		t.Fatalf("dry-run must report archived chain: out=%s err=%v", out, err)
	}
	// Rolling the active seed back to the archived old key must be refused.
	archives, err := filepath.Glob(filepath.Join(state, chain.ArchiveDirName, "*"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("archive dir missing: %v %v", archives, err)
	}
	oldSeed, err := os.ReadFile(filepath.Join(archives[0], chain.DefaultSeedName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, chain.DefaultSeedName), oldSeed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdChainVerify([]string{"--all"}); err == nil {
		t.Fatal("rollback to archived old seed must be refused")
	}
}

func TestSyncCycleAndCollectorEnvIncludeChainConfig(t *testing.T) {
	home := setupRecordScanHome(t)
	state := filepath.Join(home, ".aperture")
	t.Setenv("APERTURE_STATE_DIR", state)
	t.Setenv(chain.SeedFileEnv, "")
	t.Setenv(chain.CollectorURLEnv, "")
	t.Setenv(chain.CollectorWriteTokenFileEnv, filepath.Join(home, "sensor-write.token"))
	t.Setenv(chain.CollectorPublicKeyFileEnv, filepath.Join(home, "collector.pub"))
	t.Setenv(chain.CollectorAllowPlaintextEnv, "")
	if err := cmdChainKeygen(nil); err != nil {
		t.Fatal(err)
	}
	// No server and no collector URL: sync is a clean no-op (does not error for local-only chain).
	if err := cmdSync(nil); err != nil {
		t.Fatalf("local-only sync should no-op cleanly: %v", err)
	}
	t.Setenv(chain.SeedFileEnv, filepath.Join(state, chain.DefaultSeedName))
	t.Setenv(chain.CollectorAllowPlaintextEnv, "0")
	env := collectorEnv()
	for _, key := range []string{
		"APERTURE_STATE_DIR", chain.SeedFileEnv,
		chain.CollectorWriteTokenFileEnv, chain.CollectorPublicKeyFileEnv, chain.CollectorAllowPlaintextEnv,
	} {
		if _, ok := env[key]; !ok {
			t.Fatalf("collectorEnv missing %s: %+v", key, env)
		}
	}
	// Explicit non-loopback plaintext collector URL must fail the chain leg.
	t.Setenv(chain.CollectorURLEnv, "http://collector.example:8789")
	if err := cmdSync(nil); err == nil || !strings.Contains(err.Error(), "chain collector") {
		t.Fatalf("sync must surface invalid chain collector config: %v", err)
	}
}
