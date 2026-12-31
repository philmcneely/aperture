package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/chain"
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
