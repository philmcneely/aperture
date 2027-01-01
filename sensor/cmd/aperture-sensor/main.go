// aperture-sensor — Aperture endpoint sensor.
//
// Phase 1 commands: scan (adapters + discovery scanners), push (lossless
// sealed upload), paths, capture keygen, validate, doctor.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/appidentity"
	"github.com/aperture-security/aperture/sensor/browseruse"
	"github.com/aperture-security/aperture/sensor/capabilities"
	"github.com/aperture-security/aperture/sensor/chain"
	"github.com/aperture-security/aperture/sensor/collector"
	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/crypto"
	"github.com/aperture-security/aperture/sensor/decoy"
	"github.com/aperture-security/aperture/sensor/enforce"
	"github.com/aperture-security/aperture/sensor/hooksinstall"
	"github.com/aperture-security/aperture/sensor/indicators"
	"github.com/aperture-security/aperture/sensor/localauth"
	"github.com/aperture-security/aperture/sensor/mcpproxy"
	"github.com/aperture-security/aperture/sensor/osassistant"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/push"
	"github.com/aperture-security/aperture/sensor/records"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/rules"
	"github.com/aperture-security/aperture/sensor/scan"
	"github.com/aperture-security/aperture/sensor/ship"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sources/aider"
	"github.com/aperture-security/aperture/sensor/sources/amp"
	"github.com/aperture-security/aperture/sensor/sources/antigravity"
	"github.com/aperture-security/aperture/sensor/sources/auggie"
	"github.com/aperture-security/aperture/sensor/sources/chatgptdesktop"
	"github.com/aperture-security/aperture/sensor/sources/claudecode"
	"github.com/aperture-security/aperture/sensor/sources/claudedesktop"
	"github.com/aperture-security/aperture/sensor/sources/codebuddy"
	"github.com/aperture-security/aperture/sensor/sources/codewhale"
	"github.com/aperture-security/aperture/sensor/sources/codex"
	"github.com/aperture-security/aperture/sensor/sources/continuedev"
	"github.com/aperture-security/aperture/sensor/sources/copilotcli"
	"github.com/aperture-security/aperture/sensor/sources/crush"
	"github.com/aperture-security/aperture/sensor/sources/cursor"
	"github.com/aperture-security/aperture/sensor/sources/cursorcli"
	"github.com/aperture-security/aperture/sensor/sources/deepseekharness"
	"github.com/aperture-security/aperture/sensor/sources/devincli"
	"github.com/aperture-security/aperture/sensor/sources/factorydroid"
	"github.com/aperture-security/aperture/sensor/sources/freehand"
	"github.com/aperture-security/aperture/sensor/sources/geminicli"
	"github.com/aperture-security/aperture/sensor/sources/goose"
	"github.com/aperture-security/aperture/sensor/sources/grok"
	"github.com/aperture-security/aperture/sensor/sources/hermes"
	"github.com/aperture-security/aperture/sensor/sources/iflow"
	"github.com/aperture-security/aperture/sensor/sources/jcode"
	"github.com/aperture-security/aperture/sensor/sources/junie"
	"github.com/aperture-security/aperture/sensor/sources/kimicode"
	"github.com/aperture-security/aperture/sensor/sources/kiro"
	"github.com/aperture-security/aperture/sensor/sources/lettacode"
	"github.com/aperture-security/aperture/sensor/sources/lmstudio"
	"github.com/aperture-security/aperture/sensor/sources/mimocode"
	"github.com/aperture-security/aperture/sensor/sources/minimax"
	"github.com/aperture-security/aperture/sensor/sources/musecode"
	"github.com/aperture-security/aperture/sensor/sources/omp"
	"github.com/aperture-security/aperture/sensor/sources/openclaw"
	"github.com/aperture-security/aperture/sensor/sources/opencode"
	"github.com/aperture-security/aperture/sensor/sources/openhands"
	"github.com/aperture-security/aperture/sensor/sources/openinterpreter"
	"github.com/aperture-security/aperture/sensor/sources/paseo"
	"github.com/aperture-security/aperture/sensor/sources/pi"
	"github.com/aperture-security/aperture/sensor/sources/qoder"
	"github.com/aperture-security/aperture/sensor/sources/qwen"
	"github.com/aperture-security/aperture/sensor/sources/reasonix"
	"github.com/aperture-security/aperture/sensor/sources/roofamily"
	"github.com/aperture-security/aperture/sensor/sources/tau"
	"github.com/aperture-security/aperture/sensor/sources/trae"
	"github.com/aperture-security/aperture/sensor/sources/vibe"
	"github.com/aperture-security/aperture/sensor/sources/vscode"
	"github.com/aperture-security/aperture/sensor/sources/warp"
	"github.com/aperture-security/aperture/sensor/sources/windsurf"
	"github.com/aperture-security/aperture/sensor/sources/zcode"
	"github.com/aperture-security/aperture/sensor/sources/zed"
	"github.com/aperture-security/aperture/sensor/state"
	"github.com/aperture-security/aperture/sensor/vault"
)

func usage() {
	fmt.Fprint(os.Stderr, `aperture-sensor — agentic security observability

Usage:
  aperture-sensor scan [--json] [--dry-run] [--findings] [--rules-dir DIR]...
                                              scan sources + discovery surfaces
  aperture-sensor scan --emit events|findings|indicators|summary|enforcement|all [--output PATH|--spool]
                                              emit versioned redacted NDJSON records (stdout/file/spool)
  aperture-sensor push [--dry-run]            scan and push to the central server
  aperture-sensor ship [--dry-run] [--max-attempts N] [--ignore-backoff]
                                              drain private NDJSON spool via ML-KEM sealed ingest
  aperture-sensor chain keygen|status|verify|verify-records|checkpoint|ship|rotate-key
                                              local sensor hash-chain ledger + direct collector shipping
                                              (rotate-key archives the old namespace and links a new chain; verify --all checks both)
  aperture-sensor collect [--bind 127.0.0.1] [--port 4318] [--token-file PATH]
                                              loopback OTLP/HTTP logs collector -> v2 events/spool
  aperture-sensor sync                        scheduled cycle: server push + direct chain ship
  aperture-sensor collector install|status|repair|uninstall
                                              background sync schedule (launchd/systemd/schtasks)
  aperture-sensor enforce [--port N] [--token-file PATH]
                                              loopback decision endpoint (opt-in, fail-closed)
  aperture-sensor mcp-proxy -- <cmd> [args…]  MCP stdio enforcement shim (opt-in)
  aperture-sensor decoy plant --id ID --path P --value V --fingerprint F
                                              plant a server-minted canary (value used once)
  aperture-sensor decoy check                 report canary reads/removals to the server
  aperture-sensor secrets vault-push --source <file> --backend bitwarden|1password [--name N] [--vault V]
                                              migrate a discovered secret to your password manager (value: file → CLI stdin only; source file untouched)
  aperture-sensor verify-release <file> <sig> verify a release file (ML-DSA-87)
  aperture-sensor hooks install|uninstall|status [--tool claude|codex|gemini|opencode|cursor|copilot|windsurf|qwen|cline|kimi|openclaw|pi|all]
                                              wire agent pre-tool hooks using a 0600 token file (opt-in; writes agent config)
  aperture-sensor paths [--json] [--all]      discover known source paths
  aperture-sensor capabilities [--json]       declared endpoint coverage matrix
  aperture-sensor agents [--all] [--json]     local agent/artifact/hook inventory
  aperture-sensor timeline [--path ROOT] [--agent NAME] [--format text|json]
                                              offline per-session forensic timeline
  aperture-sensor case build|verify|keygen    portable SHA-512 + ML-DSA case bundles
  aperture-sensor rules check|list|test|sync validate, list, or fixture-test detection rules;
                                              sync a verified signed rule bundle (ML-DSA-65)
  aperture-sensor doctor                      config / sources / state health
  aperture-sensor capture keygen              generate an ML-KEM-1024 capture keypair
  aperture-sensor validate <batch.json>       validate an ingest batch against schema v1/v2

Push configuration (env):
  APERTURE_SERVER_URL       https://… (loopback http allowed for dev)
  APERTURE_TOKEN            per-sensor bearer token
  APERTURE_INGEST_PUBLIC_KEY  base64 ML-KEM-1024 server ingest key (required)
  APERTURE_USER_EMAIL       attribution identity override

Sensor hash-chain direct shipping configuration (env + 0600 files):
  APERTURE_SENSOR_CHAIN_SEED_FILE  ML-DSA-65 seed (default ~/.aperture/chain-signing.seed)
  APERTURE_COLLECTOR_URL           collector base URL (https non-loopback)
  APERTURE_COLLECTOR_WRITE_TOKEN_FILE  sensor write token file (0600)
  APERTURE_COLLECTOR_PUBLIC_KEY_FILE   pinned collector receipt public key set (one or more raw/base64 keys)
`)
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	var err error
	switch args[0] {
	case "scan":
		err = cmdScan(args[1:])
	case "push":
		err = cmdPush(args[1:])
	case "ship":
		err = cmdShip(args[1:])
	case "chain":
		err = cmdChain(args[1:])
	case "sync":
		err = cmdSync(args[1:])
	case "collect":
		err = cmdCollect(args[1:])
	case "collector":
		err = cmdCollector(args[1:])
	case "enforce":
		err = cmdEnforce(args[1:])
	case "mcp-proxy":
		err = cmdMcpProxy(args[1:])
	case "decoy":
		err = cmdDecoy(args[1:])
	case "secrets":
		err = cmdSecrets(args[1:])
	case "verify-release":
		err = cmdVerifyRelease(args[1:])
	case "hooks":
		err = cmdHooks(args[1:])
	case "paths":
		err = cmdPaths(args[1:])
	case "capabilities":
		err = cmdCapabilities(args[1:])
	case "agents":
		err = cmdAgents(args[1:])
	case "timeline":
		err = cmdTimeline(args[1:])
	case "case":
		err = cmdCase(args[1:])
	case "rules":
		err = cmdRules(args[1:])
	case "doctor":
		err = cmdDoctor()
	case "capture":
		if len(args) > 1 && args[1] == "keygen" {
			err = cmdCaptureKeygen()
		} else {
			usage()
			os.Exit(2)
		}
	case "validate":
		if len(args) < 2 {
			usage()
			os.Exit(2)
		}
		err = cmdValidate(args[1])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// adapters is the Phase-1/2 registry (top-5 fleet sources + expansion).
var adapters = []sources.Adapter{
	claudecode.Adapter{},
	codex.Adapter{},
	cursor.Adapter{},
	opencode.Adapter{},
	geminicli.Adapter{},
	copilotcli.Adapter{},
	goose.Adapter{},
	aider.Adapter{},
	warp.Adapter{},
	zed.Adapter{},
	claudedesktop.Adapter{},
	chatgptdesktop.Adapter{},
	vscode.Adapter{},
	roofamily.Adapter{},
	cursorcli.Adapter{},
	continuedev.Adapter{},
	amp.Adapter{},
	lmstudio.Adapter{},
	qwen.Adapter{},
	kiro.Adapter{},
	openhands.Adapter{},
	pi.Adapter{},
	crush.Adapter{},
	openclaw.Adapter{},
	kimicode.Adapter{},
	factorydroid.Adapter{},
	auggie.Adapter{},
	junie.Adapter{},
	devincli.Adapter{},
	antigravity.Adapter{},
	grok.Adapter{},
	musecode.Adapter{},
	windsurf.Adapter{},
	hermes.Adapter{},
	zcode.Adapter{},
	vibe.Adapter{},
	codebuddy.Adapter{},
	codewhale.Adapter{},
	trae.Adapter{},
	jcode.Adapter{},
	minimax.Adapter{},
	iflow.Adapter{},
	freehand.Adapter{},
	openinterpreter.Adapter{},
	lettacode.Adapter{},
	reasonix.Adapter{},
	deepseekharness.Adapter{},
	paseo.Adapter{},
	mimocode.Adapter{},
	tau.Adapter{},
	qoder.Adapter{},
	omp.Adapter{},
}

func stateDir() string {
	if d := os.Getenv("APERTURE_STATE_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".aperture")
}

// MaxSessionsPerBatch bounds one push batch (schema max 500). Larger
// scans are chunked by the caller; cursors advance per acked chunk.
const MaxSessionsPerBatch = 100

// collect runs adapters + scanners into one validated batch.
func collect(sinceMS int64) (*contract.IngestBatch, []string, error) {
	batch, warnings, _, err := collectDetailed(sinceMS)
	return batch, warnings, err
}

// collectDetailed additionally returns per-adapter parser diagnostics for
// checkin coverage telemetry. Diagnostics are bounded metadata only.
func collectDetailed(sinceMS int64) (*contract.IngestBatch, []string, map[string]*sources.Diagnostics, error) {
	var warnings []string
	var bySource [][]contract.Session
	diags := map[string]*sources.Diagnostics{}
	batch := &contract.IngestBatch{
		BatchID:       fmt.Sprintf("batch_%d", time.Now().UnixNano()),
		SchemaVersion: contract.CurrentSchemaVersion,
		Attribution:   sources.LocalAttribution("sensor"),
		PushedAt:      time.Now().UTC().Format(time.RFC3339),
		Sessions:      []contract.Session{},
	}
	for _, a := range adapters {
		if !a.Discover() {
			continue
		}
		d := sources.NewDiagnostics()
		diags[a.Slug()] = d
		sessions, err := a.Scan(sources.ScanOpts{
			SinceMillis: sinceMS,
			Attribution: sources.LocalAttribution(a.Slug()),
			Diagnostics: d,
		})
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", a.Slug(), err))
			d.AddCount("scan-error", 1, "source adapter scan failed")
			continue // degrade with warning; never fail the whole scan
		}
		if len(sessions) > 0 {
			bySource = append(bySource, sessions)
		}
	}
	batch.McpServers = scan.McpServers()
	creds := scan.Credentials()
	batch.SecretExposures = creds.Exposures
	batch.Inventory = scan.Inventory()
	hooks := scan.Hooks()
	batch.Hooks = hooks.Hooks
	batch.Skills = scan.Skills()
	batch.AppAccounts = appidentity.Scan()
	batch.BrowserUse = browseruse.Scan()
	batch.AssistantUse = osassistant.Scan()
	// Bound the batch: discovery surfaces ride the FIRST chunk only.
	// Interleave adapters round-robin so a single busy source can't starve
	// the others out of the capped batch.
	batch.Sessions = interleave(bySource, MaxSessionsPerBatch)
	for si := range batch.Sessions {
		for ai := range batch.Sessions[si].Actions {
			contract.ApplyActionDefaults(&batch.Sessions[si].Actions[ai], "artifact")
		}
	}
	if err := contract.Validate(batch); err != nil {
		return nil, warnings, diags, fmt.Errorf("collected batch failed schema validation: %w", err)
	}
	return batch, warnings, diags, nil
}

// interleave takes sessions round-robin across sources up to max.
func interleave(bySource [][]contract.Session, max int) []contract.Session {
	out := make([]contract.Session, 0, max)
	for round := 0; len(out) < max; round++ {
		progress := false
		for _, src := range bySource {
			if round < len(src) {
				out = append(out, src[round])
				progress = true
				if len(out) >= max {
					break
				}
			}
		}
		if !progress {
			break
		}
	}
	return out
}

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "JSON output")
	dryRun := fs.Bool("dry-run", false, "preview only (nothing leaves the machine)")
	findingsOut := fs.Bool("findings", false, "evaluate local observe-only detection rules")
	noBuiltinRules := fs.Bool("no-builtin-rules", false, "load operator rules only (with --findings)")
	var ruleDirs stringList
	fs.Var(&ruleDirs, "rules-dir", "operator rules directory for --findings (repeatable)")
	emitOpt := fs.String("emit", "", "emit redacted NDJSON records: events|findings|indicators|summary|enforcement|all")
	output := fs.String("output", "", "record output path for --emit (default stdout; mode 0600, rotated)")
	spoolOut := fs.Bool("spool", false, "write --emit records to the private local spool for `ship` (default events)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *emitOpt != "" && *jsonOut {
		return fmt.Errorf("scan: --emit cannot be combined with --json")
	}
	if *output != "" && *emitOpt == "" && !*spoolOut {
		return fmt.Errorf("scan: --output requires --emit")
	}
	if *spoolOut && *output != "" {
		return fmt.Errorf("scan: --spool and --output are mutually exclusive")
	}
	var emitMode records.EmitMask
	if *emitOpt != "" || *spoolOut {
		rawEmit := *emitOpt
		if rawEmit == "" && *spoolOut {
			rawEmit = "events"
		}
		parsed, err := records.ParseEmit(rawEmit)
		if err != nil {
			return err
		}
		if *spoolOut && parsed&records.EmitEvents == 0 {
			return fmt.Errorf("scan: --spool requires --emit events or all")
		}
		emitMode = parsed
	}
	_ = dryRun // scan never transmits; flag accepted for CLI symmetry
	batch, warnings, err := collect(0)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	var findings []rules.LocalFinding
	if *findingsOut || emitMode&records.EmitFindings != 0 {
		findings, err = localObserveFindings(batch, ruleDirs, *noBuiltinRules)
		if err != nil {
			return err
		}
	}
	if emitMode != 0 {
		var inds []indicators.Indicator
		if emitMode&records.EmitIndicators != 0 {
			inds = indicators.Extract(batch, indicators.Options{})
		}
		envelopes, err := records.FromBatch(batch, findings, records.BatchOptions{
			ObservedAt: time.Now().UTC(),
			Warnings:   warnings,
			Indicators: inds,
		})
		if err != nil {
			return err
		}
		envelopes = records.Select(envelopes, emitMode)
		if *spoolOut {
			sp, err := ship.OpenSpool(filepath.Join(stateDir(), "spool"), ship.SpoolOptions{})
			if err != nil {
				return err
			}
			segments, err := sp.Append(envelopes)
			if err != nil {
				return err
			}
			if _, ledger, chainErr := openOptionalChainLedger(); chainErr != nil {
				return fmt.Errorf("scan: chain ledger: %w", chainErr)
			} else if ledger != nil {
				defer ledger.Close()
				for _, env := range envelopes {
					if _, err := ledger.AppendRecord(env); err != nil {
						return fmt.Errorf("scan: chain append: %w", err)
					}
				}
			}
			fmt.Printf("spooled %d record(s) in %d segment(s)\n", len(envelopes), len(segments))
			return nil
		}
		if *output == "" || *output == "-" {
			return records.WriteNDJSON(os.Stdout, envelopes)
		}
		sink, err := records.NewFileSink(*output, records.FileSinkOptions{})
		if err != nil {
			return err
		}
		if err := sink.Write(envelopes); err != nil {
			return err
		}
		fmt.Printf("wrote %d record(s) to %s\n", len(envelopes), sink.Path())
		return nil
	}
	if *jsonOut {
		if !*findingsOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(batch)
		}
		return emitJSON(struct {
			Batch    any                  `json:"batch"`
			Findings []rules.LocalFinding `json:"findings"`
		}{Batch: batch, Findings: findings})
	}
	actions := 0
	for _, s := range batch.Sessions {
		actions += len(s.Actions)
	}
	fmt.Printf("sessions: %d  actions: %d  mcp servers: %d  credential exposures: %d  inventory: %d\n",
		len(batch.Sessions), actions, len(batch.McpServers), len(batch.SecretExposures), len(batch.Inventory))
	for _, s := range batch.Sessions {
		fmt.Printf("  %-14s %-40s %d actions\n", s.Attribution.ToolSlug, s.ExternalSessionID, len(s.Actions))
	}
	if *findingsOut {
		fmt.Printf("local findings: %d\n", len(findings))
		for _, f := range findings {
			fmt.Printf("  [%s] %s %s session=%s events=%d\n", f.Severity, f.RuleID, f.Title, f.SessionID, len(f.EventIDs))
		}
	}
	return nil
}

func cmdPush(args []string) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "preview what would ship (nothing leaves the machine)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := state.Open(stateDir())
	if err != nil {
		return err
	}
	defer st.Close()

	// Watermark: the newest cursor across adapters bounds the scan.
	var since int64
	for _, a := range adapters {
		ms, err := st.Cursor(a.Slug())
		if err != nil {
			return err
		}
		if ms > since {
			since = ms
		}
	}
	batch, warnings, diags, err := collectDetailed(since)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}

	if *dryRun {
		actions := 0
		for _, s := range batch.Sessions {
			actions += len(s.Actions)
		}
		fmt.Printf("dry-run: would ship %d sessions (%d actions), %d mcp servers, %d credential exposures, %d inventory items — nothing leaves the machine\n",
			len(batch.Sessions), actions, len(batch.McpServers), len(batch.SecretExposures), len(batch.Inventory))
		return nil
	}

	pub, err := push.DecodePublicKey(os.Getenv("APERTURE_INGEST_PUBLIC_KEY"))
	if err != nil {
		return fmt.Errorf("APERTURE_INGEST_PUBLIC_KEY: %w", err)
	}
	client, err := push.NewClient(push.Config{
		ServerURL: os.Getenv("APERTURE_SERVER_URL"),
		Token:     os.Getenv("APERTURE_TOKEN"),
		PublicKey: pub,
	})
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	start := time.Now()
	acked, err := client.Flush(st, batch, now)
	if err != nil {
		return err
	}
	// Cursors advance ONLY for acked batches (lossless retry otherwise).
	for _, id := range acked {
		if id == batch.BatchID {
			for _, a := range adapters {
				if err := st.AdvanceCursor(a.Slug(), now); err != nil {
					return err
				}
			}
		}
	}
	fmt.Printf("pushed: %d batch(es) acked\n", len(acked))

	// Self-heal: re-arm the schedule if it was disabled (best-effort).
	repairCollectorIfInstalled()

	// Checkin: report the outcome so the fleet panel sees this machine.
	attr := sources.LocalAttribution("sensor")
	ck := push.NewCheckin(attr.MachineID, attr.Hostname, attr.UserEmail, 30)
	ck.BatchesAcked = len(acked)
	ck.SessionsShipped = len(batch.Sessions)
	ck.DurationMS = time.Since(start).Milliseconds()
	ck.SourceErrors = warnings
	for _, a := range adapters {
		if a.Discover() {
			ck.SourcesPresent = append(ck.SourcesPresent, a.Slug())
		}
	}
	ck.CoverageVersion = capabilities.SchemaVersion
	ck.Coverage = buildCoverageTelemetry(batch, diags)
	if err := client.SendCheckin(ck); err != nil {
		fmt.Fprintln(os.Stderr, "warning: checkin failed:", err)
	}
	return nil
}

// collectorEnv captures the non-secret/pointer configuration needed by the
// scheduled sync cycle. Secret values stay in 0600 files referenced by *_FILE
// pointers (existing APERTURE_TOKEN is retained for backward compatibility).
func collectorEnv() map[string]string {
	keys := []string{
		"APERTURE_SERVER_URL", "APERTURE_TOKEN", "APERTURE_INGEST_PUBLIC_KEY", "APERTURE_USER_EMAIL",
		"APERTURE_STATE_DIR",
		chain.SeedFileEnv, chain.CollectorURLEnv, chain.CollectorWriteTokenFileEnv,
		chain.CollectorPublicKeyFileEnv, chain.CollectorAllowPlaintextEnv,
	}
	env := map[string]string{}
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			env[k] = v
		}
	}
	return env
}

func repairCollectorIfInstalled() {
	if installed, _, _ := collector.Status(); installed {
		_ = collector.Repair(collector.Options{Env: collectorEnv()})
	}
}

// cmdSync runs one bounded background cycle: server push when configured,
// then direct sensor hash-chain shipping when collector config is present.
// Failures in one path do not skip the other; the returned error reports both.
func cmdSync(args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("sync: unexpected argument %q", fs.Arg(0))
	}
	var errs []string
	serverConfigured := os.Getenv("APERTURE_SERVER_URL") != "" && os.Getenv("APERTURE_INGEST_PUBLIC_KEY") != ""
	if serverConfigured {
		if err := cmdPush(nil); err != nil {
			errs = append(errs, "push: "+err.Error())
		}
	}
	if key, ledger, chainErr := openOptionalChainLedger(); chainErr != nil {
		errs = append(errs, "chain: "+chainErr.Error())
	} else if ledger != nil {
		defer ledger.Close()
		archives, archErr := chain.ListArchivedChains(stateDir())
		if archErr != nil {
			errs = append(errs, "chain archives: "+archErr.Error())
		}
		defer func() {
			for _, archive := range archives {
				_ = archive.Ledger.Close()
			}
		}()
		verify, verifyErr := ledger.Verify(key.PublicKey)
		activeOK := verifyErr == nil && verify.OK
		if verifyErr != nil {
			fmt.Fprintln(os.Stderr, "warning: local chain verification failed:", verifyErr)
			errs = append(errs, "chain verify: "+verifyErr.Error())
		} else if !verify.OK {
			msg := strings.Join(verify.Errors, "; ")
			fmt.Fprintln(os.Stderr, "warning: local chain verification failed:", msg)
			errs = append(errs, "chain verify: local ledger verification failed")
		}
		for _, archive := range archives {
			av, avErr := archive.Ledger.Verify(archive.Key.PublicKey)
			if avErr != nil {
				errs = append(errs, fmt.Sprintf("chain verify: archived %s: %v", archive.ChainID, avErr))
				activeOK = false
			} else if !av.OK {
				msg := strings.Join(av.Errors, "; ")
				fmt.Fprintf(os.Stderr, "warning: archived chain %s verification failed: %s\n", archive.ChainID, msg)
				errs = append(errs, fmt.Sprintf("chain verify: archived %s failed", archive.ChainID))
				activeOK = false
			}
		}
		if activeOK {
			if contErr := chain.VerifyRotationContinuity(ledger, archives); contErr != nil {
				fmt.Fprintln(os.Stderr, "warning: chain rotation continuity failed:", contErr)
				errs = append(errs, "chain verify: "+contErr.Error())
			} else if cfg, cfgErr := chain.LoadCollectorClientConfig(stateDir()); cfgErr == nil {
				if client, cErr := chain.NewCollectorClient(*cfg); cErr != nil {
					errs = append(errs, "chain collector: "+cErr.Error())
				} else {
					totalEntries, totalBatches, totalCheckpoints := 0, 0, 0
					shipOne := func(label string, l *chain.Ledger, k *chain.Key) {
						result, shipErr := chain.Ship(context.Background(), l, k, client, chain.ShipOptions{})
						if shipErr != nil {
							errs = append(errs, "chain ship: "+label+shipErr.Error())
							return
						}
						totalEntries += result.EntriesDelivered
						totalBatches += result.BatchesAcked
						totalCheckpoints += result.CheckpointsDelivered
					}
					shipOne("", ledger, key)
					for _, archive := range archives {
						shipOne(archive.ChainID+": ", archive.Ledger, archive.Key)
					}
					if totalEntries > 0 || totalCheckpoints > 0 {
						fmt.Printf("chain shipped: %d entry(ies) in %d batch(es), %d checkpoint(s)\n",
							totalEntries, totalBatches, totalCheckpoints)
					}
				}
			} else if os.Getenv(chain.CollectorURLEnv) != "" {
				errs = append(errs, "chain collector: "+cfgErr.Error())
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("sync: %s", strings.Join(errs, "; "))
	}
	return nil
}

func cmdCollector(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("collector: install|status|repair|uninstall")
	}
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("collector install", flag.ContinueOnError)
		interval := fs.Int("interval", 30, "sync interval minutes")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		env := collectorEnv()
		id, err := collector.Install(collector.Options{IntervalMinutes: *interval, Env: env})
		if err != nil {
			return err
		}
		fmt.Printf("collector installed: %s (every %d min)\n", id, *interval)
		// Install verification: the schedule must actually be loaded.
		installed, detail, _ := collector.Status()
		if !installed {
			return fmt.Errorf("install verification FAILED: schedule not loaded (%s)", detail)
		}
		fmt.Println("install verified: schedule loaded")
		return nil
	case "status":
		installed, detail, err := collector.Status()
		if err != nil {
			return err
		}
		if installed {
			fmt.Println("collector: installed")
		} else {
			fmt.Println("collector: not installed")
		}
		if detail != "" {
			fmt.Println(detail)
		}
		return nil
	case "repair":
		if err := collector.Repair(collector.Options{Env: collectorEnv()}); err != nil {
			return err
		}
		fmt.Println("collector re-armed")
		return nil
	case "uninstall":
		if err := collector.Uninstall(); err != nil {
			return err
		}
		fmt.Println("collector removed")
		return nil
	default:
		return fmt.Errorf("collector: unknown subcommand %q", args[0])
	}
}

func cmdEnforce(args []string) error {
	fs := flag.NewFlagSet("enforce", flag.ContinueOnError)
	port := fs.Int("port", 8790, "loopback port")
	mode := fs.String("mode", "enforce", "off | observe | enforce")
	home, _ := os.UserHomeDir()
	tokenFile := fs.String("token-file", localauth.ResolvePath(home), "local auth token file (mode 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := enforce.DefaultPolicy()
	p.Mode = *mode
	e := enforce.NewEngine(p)
	if chainKey, ledger, chainErr := openOptionalChainLedger(); chainErr != nil {
		fmt.Fprintln(os.Stderr, "warning: chain ledger:", chainErr)
	} else if ledger != nil {
		defer ledger.Close()
		e.SetRecordRecorder(func(rec enforce.DecisionRecord) error {
			_, err := ledger.AppendDecision(rec.AgentID, rec.ToolName, rec.ToolClass, rec.Decision, rec.Rule, rec.TargetHost, rec.Ts)
			return err
		})
		e.SetRecordErrorHandler(func(err error) {
			fmt.Fprintln(os.Stderr, "warning: chain ledger append:", err)
		})
		if cfg, cfgErr := chain.LoadCollectorClientConfig(stateDir()); cfgErr == nil {
			if client, cErr := chain.NewCollectorClient(*cfg); cErr == nil {
				shipCtx, cancel := context.WithCancel(context.Background())
				archives, archErr := chain.ListArchivedChains(stateDir())
				if archErr != nil {
					fmt.Fprintln(os.Stderr, "warning: chain archives:", archErr)
				}
				defer func() {
					cancel()
					for _, archive := range archives {
						_ = archive.Ledger.Close()
					}
				}()
				go chain.ShipLoop(shipCtx, ledger, chainKey, client, 15*time.Second, nil, func(err error) {
					fmt.Fprintln(os.Stderr, "warning: chain ship:", err)
				})
				for _, archive := range archives {
					archive := archive
					go chain.ShipLoop(shipCtx, archive.Ledger, archive.Key, client, 15*time.Second, nil, func(err error) {
						fmt.Fprintf(os.Stderr, "warning: chain ship (%s): %v\n", archive.ChainID, err)
					})
				}
				fmt.Println("chain: local ledger + direct collector shipping enabled")
			} else {
				fmt.Fprintln(os.Stderr, "warning: chain collector:", cErr)
			}
		} else if os.Getenv(chain.CollectorURLEnv) != "" {
			fmt.Fprintln(os.Stderr, "warning: chain collector:", cfgErr)
		} else {
			fmt.Println("chain: local ledger enabled (direct collector shipping not configured)")
		}
	}
	var token string
	var err error
	if legacy := os.Getenv("APERTURE_ENFORCE_TOKEN"); legacy != "" {
		if err := localauth.Write(*tokenFile, legacy); err != nil {
			return err
		}
		token = legacy
		fmt.Println("note: APERTURE_ENFORCE_TOKEN migrated to the local token file; prefer the file directly")
	} else {
		token, err = localauth.Ensure(*tokenFile)
		if err != nil {
			return err
		}
	}
	addr, stop, err := e.Serve(token, *port)
	if err != nil {
		return err
	}
	defer stop()
	fmt.Printf("enforcement endpoint: http://%s/decide (mode=%s, fail-closed, token-file=%s)\n", addr, *mode, *tokenFile)
	// Policy-signing key: env override, else the committed embedded key.
	// With a key configured, unsigned/forged bundles are refused and the
	// cache expires into fail-closed holds.
	policyPub, err := loadPolicyPub()
	if err != nil {
		return err
	}
	// Policy sync: when a server is configured, the authoritative bundle
	// (class rules + host rules + revocations + halt) refreshes on a
	// short cadence.
	if server := os.Getenv("APERTURE_SERVER_URL"); server != "" {
		syncStop := make(chan struct{})
		defer close(syncStop)
		go enforce.SyncLoop(e, server, os.Getenv("APERTURE_TOKEN"), sources.MachineID(), syncStop, func(err error) {
			fmt.Fprintln(os.Stderr, "warning: policy sync:", err)
		}, policyPub)
		go enforce.ReportLoop(e, server, os.Getenv("APERTURE_TOKEN"), sources.MachineID(), syncStop, func(err error) {
			fmt.Fprintln(os.Stderr, "warning: decision report:", err)
		})
		fmt.Println("policy sync: enabled (ML-DSA-65 verified; revocations apply mid-flight)")
		fmt.Println("decision reports: enabled (holds become STEP_UP approval requests)")
	}
	// Block until interrupted.
	select {}
}

// loadPolicyPub resolves the policy-signing public key: env override
// (base64) or the committed embedded default. An explicitly-set but
// malformed env value is an error — never silently downgrade.
func loadPolicyPub() ([]byte, error) {
	if env := os.Getenv("APERTURE_POLICY_SIGNING_PUBLIC"); env != "" {
		pub, err := base64.StdEncoding.DecodeString(env)
		if err != nil {
			return nil, fmt.Errorf("APERTURE_POLICY_SIGNING_PUBLIC: bad base64: %w", err)
		}
		return pub, nil
	}
	return base64.StdEncoding.DecodeString(policySigningPubB64)
}

func cmdMcpProxy(args []string) error {
	// Everything after -- is the upstream MCP server command.
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep == len(args)-1 {
		return fmt.Errorf("mcp-proxy: usage: mcp-proxy [--agent ID] -- <command> [args…]")
	}
	agentID := "mcp:default"
	for i := 0; i < sep-1; i++ {
		if args[i] == "--agent" {
			agentID = args[i+1]
		}
	}
	p := &mcpproxy.Proxy{Engine: enforce.NewEngine(nil), AgentID: agentID, RedactResults: true}
	return p.Run(os.Stdin, os.Stdout, args[sep+1], args[sep+2:])
}

func cmdDecoy(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("decoy: plant|check")
	}
	statePath := filepath.Join(stateDir(), "decoys.json")
	st, err := decoy.Load(statePath)
	if err != nil {
		return err
	}
	switch args[0] {
	case "plant":
		fs := flag.NewFlagSet("decoy plant", flag.ContinueOnError)
		id := fs.String("id", "", "decoy id from the server")
		path := fs.String("path", "", "plant path")
		value := fs.String("value", "", "canary value (shown once by the server)")
		fp := fs.String("fingerprint", "", "salted fingerprint from the server")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *id == "" || *path == "" || *value == "" || *fp == "" {
			return fmt.Errorf("decoy plant: --id --path --value --fingerprint all required")
		}
		if err := st.PlantFile(*id, *path, *value, *fp); err != nil {
			return err
		}
		if err := st.Save(statePath); err != nil {
			return err
		}
		fmt.Printf("planted %s at %s (value not retained)\n", *id, *path)
		return nil
	case "check":
		touches := st.Check()
		if len(touches) == 0 {
			fmt.Println("no canary activity")
			return nil
		}
		server := os.Getenv("APERTURE_SERVER_URL")
		token := os.Getenv("APERTURE_TOKEN")
		for _, t := range touches {
			fmt.Printf("canary touched: %s (%s)\n", t.DecoyID, t.Path)
			if server != "" && token != "" {
				body, _ := json.Marshal(map[string]string{
					"fingerprint": t.Fingerprint, "machineId": sources.MachineID(), "path": t.Path,
				})
				resp, err := http.Post(server+"/api/v1/decoys/check", "application/json", bytes.NewReader(body))
				if err != nil {
					fmt.Fprintln(os.Stderr, "warning: decoy report:", err)
					continue
				}
				resp.Body.Close()
			}
		}
		return nil
	default:
		return fmt.Errorf("decoy: unknown subcommand %q", args[0])
	}
}

func cmdSecrets(args []string) error {
	if len(args) == 0 || args[0] != "vault-push" {
		return fmt.Errorf("secrets: vault-push --source <file> --backend bitwarden|1password")
	}
	fs := flag.NewFlagSet("secrets vault-push", flag.ContinueOnError)
	source := fs.String("source", "", "file containing the secret")
	backendName := fs.String("backend", "", "bitwarden|1password")
	name := fs.String("name", "", "item name (default aperture/<file basename>)")
	vaultName := fs.String("vault", "", "target vault (1password)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *source == "" || *backendName == "" {
		return fmt.Errorf("secrets vault-push: --source and --backend required")
	}
	backend, err := vault.For(*backendName)
	if err != nil {
		return err
	}
	if op, ok := backend.(*vault.OnePassword); ok && *vaultName != "" {
		op.Vault = *vaultName
	}
	// Fail-closed BEFORE reading the value: CLI must exist and be unlocked.
	if err := backend.Available(); err != nil {
		return err
	}
	data, err := os.ReadFile(*source)
	if err != nil {
		return err
	}
	hits := redact.Scan(string(data), 1)
	if len(hits) == 0 {
		return fmt.Errorf("secrets vault-push: no credential-shaped value found in %s", *source)
	}
	// Extract the FIRST match's raw value locally; it goes straight to
	// the CLI stdin and is never stored, logged, or transmitted here.
	value := redact.FirstMatch(string(data))
	if value == "" {
		return fmt.Errorf("secrets vault-push: could not isolate the credential value")
	}
	itemName := *name
	if itemName == "" {
		itemName = "aperture/" + filepath.Base(*source)
	}
	note := fmt.Sprintf("Migrated by Aperture from %s (%s). ROTATE the original credential — vaulting does not un-leak it.", *source, hits[0].Pattern)
	if err := backend.Push(itemName, value, note); err != nil {
		return err
	}
	fmt.Printf("pushed %s to %s (source file untouched; rotate the original credential)\n", itemName, backend.Name())
	return nil
}

func cmdDoctor() error {
	fmt.Println("sources:")
	for _, a := range adapters {
		status := "absent"
		if a.Discover() {
			status = "present"
		}
		fmt.Printf("  %-14s %s\n", a.Slug(), status)
	}
	coverage := capabilities.Summarize()
	fmt.Printf("coverage registry: %d surfaces (%d parser-backed, %d live, %d pre-action trust-gated, %d managed; %d verified, %d unverified, %d deferred, %d unsupported)\n",
		coverage.Surfaces, coverage.Forensic, coverage.Live, coverage.PreAction, coverage.Managed,
		coverage.Verified, coverage.Unverified, coverage.Deferred, coverage.Unsupported)
	hookStates := localHookStates()
	installedHooks := 0
	for _, state := range hookStates {
		if state.installed {
			installedHooks++
		}
	}
	fmt.Printf("hooks: %d adapter(s) installed (see `aperture-sensor agents` for per-surface wiring)\n", installedHooks)
	for _, adapter := range hooksinstall.AllAdapters() {
		info := adapter.Info()
		if h := hookStates[info.ID]; h.installed {
			if h.warning != "" {
				fmt.Printf("  hook degraded: %s: %s\n", info.ID, h.warning)
			}
			if h.advisory != "" {
				fmt.Printf("  hook advisory: %s: %s\n", info.ID, h.advisory)
			}
		}
	}
	fmt.Printf("path bundles resolved: %d\n", len(paths.Discover()))
	st, err := state.Open(stateDir())
	if err != nil {
		fmt.Println("state: ERROR", err)
	} else {
		defer st.Close()
		cursors, pending, err := st.Stats()
		if err != nil {
			fmt.Println("state: ERROR", err)
		} else {
			fmt.Printf("state: %d cursors, %d pending batches (%s)\n", cursors, pending, stateDir())
		}
	}
	if sp, err := ship.OpenSpool(filepath.Join(stateDir(), "spool"), ship.SpoolOptions{}); err != nil {
		fmt.Println("spool: ERROR", err)
	} else if count, bytes, err := sp.Stats(); err != nil {
		fmt.Println("spool: ERROR", err)
	} else {
		fmt.Printf("spool: %d pending segment(s), %d bytes (%s)\n", count, bytes, sp.Dir())
	}
	if key, ledger, err := openOptionalChainLedger(); err != nil {
		fmt.Println("chain: ERROR", err)
	} else if ledger != nil {
		defer ledger.Close()
		if status, stErr := ledger.Status(); stErr != nil {
			fmt.Println("chain: ERROR", stErr)
		} else {
			fmt.Printf("chain: %s entries=%d pending=%d checkpoints=%d pending=%d failures=%d (%s)\n",
				status.ChainID, status.Entries, status.PendingEntries, status.Checkpoints,
				status.PendingCheckpoints, status.ShipFailures, stateDir())
		}
		if verify, vErr := ledger.Verify(key.PublicKey); vErr != nil {
			fmt.Println("chain: verification ERROR", vErr)
		} else if !verify.OK {
			fmt.Printf("chain: verification FAILED (%d error(s)): %s\n", len(verify.Errors), strings.Join(verify.Errors, "; "))
		} else {
			fmt.Printf("chain: verification OK entries=%d checkpoints=%d\n", verify.Entries, verify.Checkpoints)
			for _, w := range verify.Warnings {
				fmt.Println("  warning:", w)
			}
		}
	} else {
		fmt.Println("chain: not configured (run `aperture-sensor chain keygen` for direct hash-chain shipping)")
	}
	if os.Getenv("APERTURE_SERVER_URL") == "" {
		fmt.Println("remote: not configured (scan-only mode)")
	} else if os.Getenv("APERTURE_INGEST_PUBLIC_KEY") == "" {
		fmt.Println("remote: URL set but APERTURE_INGEST_PUBLIC_KEY missing — push would fail closed")
	} else {
		fmt.Println("remote: configured")
		// Verify remote auth + health end-to-end (doctor depth).
		if err := checkRemote(); err != nil {
			fmt.Println("remote auth: FAIL —", err)
		} else {
			fmt.Println("remote auth: ok (healthz reachable, token accepted)")
		}
	}
	if installed, detail, _ := collector.Status(); installed {
		fmt.Println("collector: installed —", firstLine(detail))
	} else {
		fmt.Println("collector: not installed")
	}
	if _, err := os.Lstat(syncedRuleBundlePath()); err == nil {
		if pub, pubErr := loadPolicyPub(); pubErr != nil {
			fmt.Println("rule catalog: ERROR trusted policy key:", pubErr)
		} else if b, _, loadErr := rules.LoadBundleFile(syncedRuleBundlePath(), pub); loadErr != nil {
			fmt.Println("rule catalog: ERROR synced signed bundle rejected:", loadErr)
		} else {
			fmt.Printf("rule catalog: signed generation=%d digest=%s rules=%d (%s)\n", b.Generation, shortDigest(b.Digest), len(b.Rules), syncedRuleBundlePath())
		}
	} else if cat, err := rules.LoadCatalog(nil, false); err != nil {
		fmt.Println("rule catalog: ERROR embedded catalog:", err)
	} else {
		fmt.Printf("rule catalog: embedded built-ins (%d rules; no synced signed bundle)\n", len(cat.Rules))
	}
	return nil
}

// checkRemote verifies the server is reachable AND the token is accepted
// (healthz alone proves reachability; an authed endpoint proves the token).
func checkRemote() error {
	server := strings.TrimRight(os.Getenv("APERTURE_SERVER_URL"), "/")
	token := os.Getenv("APERTURE_TOKEN")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(server + "/healthz")
	if err != nil {
		return fmt.Errorf("healthz: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("healthz: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, server+"/api/v1/stats", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp2, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("authed stats: %w", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode == 401 {
		return fmt.Errorf("token rejected (401)")
	}
	if resp2.StatusCode >= 400 {
		return fmt.Errorf("authed stats: %d", resp2.StatusCode)
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func cmdPaths(args []string) error {
	fs := flag.NewFlagSet("paths", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "JSON output")
	all := fs.Bool("all", false, "list the full registry")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *all {
		type entry struct {
			Slug        string                `json:"slug"`
			Description string                `json:"description"`
			Kind        string                `json:"kind"`
			Candidates  map[paths.OS][]string `json:"candidates"`
		}
		var out []entry
		for _, b := range paths.KnownPaths {
			out = append(out, entry{b.Slug, b.Description, string(b.Kind), b.Candidates})
		}
		return emitJSON(out)
	}
	discovered := paths.Discover()
	if *jsonOut {
		type entry struct {
			Slug     string `json:"slug"`
			Kind     string `json:"kind"`
			Resolved string `json:"resolved"`
		}
		out := make([]entry, 0, len(discovered))
		for _, d := range discovered {
			out = append(out, entry{d.Bundle.Slug, string(d.Bundle.Kind), d.Resolved})
		}
		return emitJSON(out)
	}
	if len(discovered) == 0 {
		fmt.Println("no known source paths found on this machine")
		return nil
	}
	for _, d := range discovered {
		fmt.Printf("%-32s %-12s %s\n", d.Bundle.Slug, d.Bundle.Kind, d.Resolved)
	}
	return nil
}

func cmdCapabilities(args []string) error {
	fs := flag.NewFlagSet("capabilities", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	list := capabilities.All()
	if *jsonOut {
		return emitJSON(list)
	}
	fmt.Printf("%-20s %-8s %-5s %-7s %-7s %-12s %-11s %-10s %s\n", "AGENT", "FORENSIC", "LIVE", "PRE-ACT", "MANAGED", "ENFORCEMENT", "VERIFICATION", "WINDOWS", "LABELS")
	yes := func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	}
	for _, s := range list {
		fmt.Printf("%-20s %-8s %-5s %-7s %-7s %-12s %-11s %-10s %s\n",
			s.Agent, yes(s.Forensic), yes(s.LiveCapture), yes(s.PreAction), yes(s.Managed),
			s.Enforcement, s.Verification, s.OSVerification["windows"], strings.Join(s.Labels, ","))
	}
	return nil
}

func cmdCaptureKeygen() error {
	kp, err := crypto.GenerateCaptureKey()
	if err != nil {
		return err
	}
	fmt.Println("# ML-KEM-1024 capture keypair (FIPS 203).")
	fmt.Println("# PRIVATE SEED: store ONLY in an authorized vault. Never on endpoints, never in git.")
	fmt.Println("APERTURE_CAPTURE_PUBLIC_KEY=" + b64(kp.PublicBytes()))
	fmt.Println("APERTURE_CAPTURE_PRIVATE_SEED=" + b64(kp.PrivateSeed()))
	return nil
}

func cmdValidate(path string) error {
	b, err := contract.LoadBatch(path)
	if err != nil {
		return err
	}
	fmt.Printf("ok: %s (%d sessions, schema v%d)\n", path, len(b.Sessions), b.SchemaVersion)
	return nil
}

func emitJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func b64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}
