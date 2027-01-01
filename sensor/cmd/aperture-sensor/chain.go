package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/chain"
	"github.com/aperture-security/aperture/sensor/sources"
)

func openOptionalChainLedger() (*chain.Key, *chain.Ledger, error) {
	state := stateDir()
	seedPath := chain.ResolveSeedPath(state)
	if _, err := os.Lstat(seedPath); err != nil {
		if os.IsNotExist(err) {
			if strings.TrimSpace(os.Getenv(chain.SeedFileEnv)) != "" {
				return nil, nil, fmt.Errorf("%s references a missing file", chain.SeedFileEnv)
			}
			return nil, nil, nil
		}
		return nil, nil, err
	}
	key, err := chain.LoadKeyFile(seedPath)
	if err != nil {
		return nil, nil, err
	}
	ledger, err := chain.Open(state)
	if err != nil {
		return nil, nil, err
	}
	chainID := chain.ChainID(key.PublicKey, sources.MachineID())
	if _, err := ledger.EnsureMeta(chainID, key.Fingerprint); err != nil {
		_ = ledger.Close()
		return nil, nil, err
	}
	return key, ledger, nil
}

func openChainLedgerRequired() (*chain.Key, *chain.Ledger, error) {
	key, ledger, err := openOptionalChainLedger()
	if err != nil {
		return nil, nil, err
	}
	if key == nil || ledger == nil {
		return nil, nil, fmt.Errorf("chain: not configured (run `aperture-sensor chain keygen` or set %s)", chain.SeedFileEnv)
	}
	return key, ledger, nil
}

func cmdChain(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("chain: keygen|status|verify|verify-records|checkpoint|ship")
	}
	switch args[0] {
	case "keygen":
		return cmdChainKeygen(args[1:])
	case "status":
		return cmdChainStatus(args[1:])
	case "verify":
		return cmdChainVerify(args[1:])
	case "verify-records":
		return cmdChainVerifyRecords(args[1:])
	case "checkpoint":
		return cmdChainCheckpoint(args[1:])
	case "ship":
		return cmdChainShip(args[1:])
	default:
		return fmt.Errorf("chain: unknown subcommand %q", args[0])
	}
}

func cmdChainKeygen(args []string) error {
	fs := flag.NewFlagSet("chain keygen", flag.ContinueOnError)
	state := stateDir()
	seedFile := fs.String("seed-file", chain.ResolveSeedPath(state), "new base64 ML-DSA-65 seed file (mode 0600)")
	pubFile := fs.String("public-key-file", filepath.Join(state, chain.DefaultPublicName), "new raw ML-DSA-65 public key file (mode 0600)")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := chain.WriteKeyPair(*seedFile, *pubFile)
	if err != nil {
		return err
	}
	chainID := chain.ChainID(key.PublicKey, sources.MachineID())
	out := struct {
		SeedFile    string `json:"seedFile"`
		PublicFile  string `json:"publicKeyFile"`
		Fingerprint string `json:"fingerprint"`
		ChainID     string `json:"chainId"`
	}{*seedFile, *pubFile, key.Fingerprint, chainID}
	if *jsonOut {
		return emitJSON(out)
	}
	fmt.Printf("chain signing key generated:\n  seed file: %s (mode 0600; store in vault)\n  public key: %s\n  fingerprint: %s\n  chain id: %s\n",
		*seedFile, *pubFile, key.Fingerprint, chainID)
	return nil
}

func cmdChainStatus(args []string) error {
	fs := flag.NewFlagSet("chain status", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, ledger, err := openOptionalChainLedger()
	if err != nil {
		return err
	}
	if key == nil || ledger == nil {
		if *jsonOut {
			return emitJSON(chain.Status{Configured: false})
		}
		fmt.Println("chain: not configured (run `aperture-sensor chain keygen`)")
		return nil
	}
	defer ledger.Close()
	status, err := ledger.Status()
	if err != nil {
		return err
	}
	collectorCfg, cfgErr := chain.LoadCollectorClientConfig(stateDir())
	if cfgErr == nil {
		// Expose only non-secret config readiness.
		_ = collectorCfg
	}
	if *jsonOut {
		return emitJSON(struct {
			chain.Status
			CollectorConfigured bool `json:"collectorConfigured"`
		}{status, cfgErr == nil})
	}
	fmt.Printf("chain: %s\n", status.ChainID)
	fmt.Printf("  signer: %s\n", status.SignerFingerprint)
	fmt.Printf("  head: seq=%d hash=%s entries=%d pending=%d\n", status.LastSeq, status.HeadHash, status.Entries, status.PendingEntries)
	fmt.Printf("  checkpoints: %d pending=%d\n", status.Checkpoints, status.PendingCheckpoints)
	if status.ShipFailures > 0 {
		fmt.Printf("  ship failures: %d last=%q next=%s\n", status.ShipFailures, status.ShipLastError,
			time.UnixMilli(status.ShipNextAttemptMS).UTC().Format(time.RFC3339))
	}
	if cfgErr != nil {
		fmt.Printf("  collector: not configured (%v)\n", cfgErr)
	} else {
		fmt.Println("  collector: configured (values not printed)")
	}
	return nil
}

func cmdChainVerify(args []string) error {
	fs := flag.NewFlagSet("chain verify", flag.ContinueOnError)
	publicKeyFile := fs.String("public-key", "", "ML-DSA-65 public key file (default: local chain signing key)")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, ledger, err := openChainLedgerRequired()
	if err != nil {
		return err
	}
	defer ledger.Close()
	pub := key.PublicKey
	if *publicKeyFile != "" {
		pub, err = chain.LoadPublicKeyFile(*publicKeyFile)
		if err != nil {
			return err
		}
	}
	result, err := ledger.Verify(pub)
	if err != nil {
		return err
	}
	if *jsonOut {
		if err := emitJSON(result); err != nil {
			return err
		}
	} else {
		fmt.Printf("chain verified: %s\n", result.ChainID)
		fmt.Printf("  ok=%v entries=%d checkpoints=%d delivered=%d/%d head=%s\n",
			result.OK, result.Entries, result.Checkpoints,
			result.DeliveredEntries, result.DeliveredCheckpoints, result.HeadHash)
		for _, w := range result.Warnings {
			fmt.Println("  warning:", w)
		}
		for _, e := range result.Errors {
			fmt.Println("  error:", e)
		}
	}
	if !result.OK {
		return fmt.Errorf("chain verify failed: %d error(s)", len(result.Errors))
	}
	return nil
}

func cmdChainVerifyRecords(args []string) error {
	fs := flag.NewFlagSet("chain verify-records", flag.ContinueOnError)
	spool := fs.Bool("spool", false, "verify local redacted spool records against chain record digests")
	spoolDir := fs.String("spool-dir", filepath.Join(stateDir(), "spool"), "private NDJSON spool directory")
	publicKeyFile := fs.String("public-key", "", "ML-DSA-65 public key file (default: local chain signing key)")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*spool {
		return fmt.Errorf("chain verify-records: --spool is required")
	}
	key, ledger, err := openChainLedgerRequired()
	if err != nil {
		return err
	}
	defer ledger.Close()
	pub := key.PublicKey
	if *publicKeyFile != "" {
		pub, err = chain.LoadPublicKeyFile(*publicKeyFile)
		if err != nil {
			return err
		}
	}
	result, err := ledger.VerifySpoolRecords(*spoolDir, pub)
	if err != nil {
		return err
	}
	if *jsonOut {
		if err := emitJSON(result); err != nil {
			return err
		}
	} else {
		fmt.Printf("chain records verified: %s\n", result.ChainID)
		fmt.Printf("  ok=%v matched=%d spoolRecords=%d chainRecordEntries=%d segments=%d pendingMissing=%d deliveredNotInSpool=%d\n",
			result.OK, result.Matched, result.SpoolRecords, result.ChainRecordEntries,
			result.SpoolSegments, result.PendingMissing, result.DeliveredNotInSpool)
		for _, w := range result.Warnings {
			fmt.Println("  warning:", w)
		}
		for _, e := range result.Errors {
			fmt.Println("  error:", e)
		}
	}
	if !result.OK {
		return fmt.Errorf("chain verify-records failed: %d error(s)", len(result.Errors))
	}
	return nil
}

func cmdChainCheckpoint(args []string) error {
	fs := flag.NewFlagSet("chain checkpoint", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, ledger, err := openChainLedgerRequired()
	if err != nil {
		return err
	}
	defer ledger.Close()
	cp, created, err := ledger.EnsureCheckpoint(key, time.Now().UTC())
	if err != nil {
		return err
	}
	if *jsonOut {
		return emitJSON(struct {
			Checkpoint *chain.CheckpointArtifact `json:"checkpoint"`
			Created    bool                      `json:"created"`
		}{cp, created})
	}
	if cp == nil {
		fmt.Println("chain checkpoint: no entries")
		return nil
	}
	fmt.Printf("chain checkpoint: %s seq=%d headSeq=%d rows=%d created=%v\n",
		cp.CheckpointID, cp.CheckpointSeq, cp.HeadSeq, cp.RowCount, created)
	return nil
}

func cmdChainShip(args []string) error {
	fs := flag.NewFlagSet("chain ship", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "show pending chain entries/checkpoints without sending")
	maxAttempts := fs.Int("max-attempts", 0, "attempts per request (0 = default)")
	ignoreBackoff := fs.Bool("ignore-backoff", false, "ignore persisted retry backoff")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *maxAttempts < 0 {
		return fmt.Errorf("chain ship: --max-attempts must be nonnegative")
	}
	key, ledger, err := openChainLedgerRequired()
	if err != nil {
		return err
	}
	defer ledger.Close()
	cfg, err := chain.LoadCollectorClientConfig(stateDir())
	if err != nil {
		if *dryRun {
			// Dry-run still validates local chain but reports unconfigured collector cleanly.
			status, stErr := ledger.Status()
			if stErr != nil {
				return stErr
			}
			out := struct {
				DryRun bool `json:"dryRun"`
				chain.Status
				Configured bool `json:"collectorConfigured"`
			}{true, status, false}
			if *jsonOut {
				return emitJSON(out)
			}
			fmt.Printf("dry-run: %d pending entry(ies), %d pending checkpoint(s) (%s); collector not configured\n",
				status.PendingEntries, status.PendingCheckpoints, status.ChainID)
			return nil
		}
		return err
	}
	if *dryRun {
		status, stErr := ledger.Status()
		if stErr != nil {
			return stErr
		}
		out := struct {
			DryRun bool `json:"dryRun"`
			chain.Status
			Configured bool `json:"collectorConfigured"`
		}{true, status, true}
		if *jsonOut {
			return emitJSON(out)
		}
		fmt.Printf("dry-run: %d pending entry(ies), %d pending checkpoint(s) (%s) — nothing sent\n",
			status.PendingEntries, status.PendingCheckpoints, status.ChainID)
		return nil
	}
	client, err := chain.NewCollectorClient(*cfg)
	if err != nil {
		return err
	}
	result, shipErr := chain.Ship(context.Background(), ledger, key, client, chain.ShipOptions{
		IgnoreBackoff: *ignoreBackoff,
		MaxAttempts:   *maxAttempts,
	})
	if shipErr == nil && !result.Deferred {
		repairCollectorIfInstalled()
	}
	if *jsonOut {
		if err := emitJSON(result); err != nil {
			return err
		}
	} else if result.Deferred {
		fmt.Printf("chain ship deferred by backoff: %d pending entry(ies), %d pending checkpoint(s)\n",
			result.PendingEntries, result.PendingCheckpoints)
	} else {
		fmt.Printf("chain shipped: %d entry(ies) in %d batch(es), %d checkpoint(s); pending %d/%d\n",
			result.EntriesDelivered, result.BatchesAcked, result.CheckpointsDelivered,
			result.PendingEntries, result.PendingCheckpoints)
	}
	return shipErr
}
