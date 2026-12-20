// aperture-sensor — Aperture endpoint sensor.
//
// Phase 1 commands: scan (adapters + discovery scanners), push (lossless
// sealed upload), paths, capture keygen, validate, doctor.
package main

import (
	"bytes"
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
	"github.com/aperture-security/aperture/sensor/collector"
	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/crypto"
	"github.com/aperture-security/aperture/sensor/decoy"
	"github.com/aperture-security/aperture/sensor/enforce"
	"github.com/aperture-security/aperture/sensor/hooksinstall"
	"github.com/aperture-security/aperture/sensor/mcpproxy"
	"github.com/aperture-security/aperture/sensor/osassistant"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/push"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/rules"
	"github.com/aperture-security/aperture/sensor/scan"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/sources/aider"
	"github.com/aperture-security/aperture/sensor/sources/chatgptdesktop"
	"github.com/aperture-security/aperture/sensor/sources/claudecode"
	"github.com/aperture-security/aperture/sensor/sources/claudedesktop"
	"github.com/aperture-security/aperture/sensor/sources/codex"
	"github.com/aperture-security/aperture/sensor/sources/copilotcli"
	"github.com/aperture-security/aperture/sensor/sources/cursor"
	"github.com/aperture-security/aperture/sensor/sources/cursorcli"
	"github.com/aperture-security/aperture/sensor/sources/finaladapters"
	"github.com/aperture-security/aperture/sensor/sources/geminicli"
	"github.com/aperture-security/aperture/sensor/sources/goose"
	"github.com/aperture-security/aperture/sensor/sources/opencode"
	"github.com/aperture-security/aperture/sensor/sources/roofamily"
	"github.com/aperture-security/aperture/sensor/sources/smalladapters"
	"github.com/aperture-security/aperture/sensor/sources/vscode"
	"github.com/aperture-security/aperture/sensor/sources/warp"
	"github.com/aperture-security/aperture/sensor/sources/zed"
	"github.com/aperture-security/aperture/sensor/state"
	"github.com/aperture-security/aperture/sensor/vault"
)

func usage() {
	fmt.Fprint(os.Stderr, `aperture-sensor — agentic security observability

Usage:
  aperture-sensor scan [--json] [--dry-run] [--findings] [--rules-dir DIR]...
                                              scan sources + discovery surfaces
  aperture-sensor push [--dry-run]            scan and push to the central server
  aperture-sensor collector install|status|repair|uninstall
                                              background push schedule (launchd/systemd/schtasks)
  aperture-sensor enforce [--port N]          loopback decision endpoint (opt-in, fail-closed)
  aperture-sensor mcp-proxy -- <cmd> [args…]  MCP stdio enforcement shim (opt-in)
  aperture-sensor decoy plant --id ID --path P --value V --fingerprint F
                                              plant a server-minted canary (value used once)
  aperture-sensor decoy check                 report canary reads/removals to the server
  aperture-sensor secrets vault-push --source <file> --backend bitwarden|1password [--name N] [--vault V]
                                              migrate a discovered secret to your password manager (value: file → CLI stdin only; source file untouched)
  aperture-sensor verify-release <file> <sig> verify a release file (ML-DSA-87)
  aperture-sensor hooks install|uninstall [--tool claude|codex|gemini|opencode|all]
                                              wire agent pre-tool hooks to the decision endpoint (opt-in; writes agent config)
  aperture-sensor paths [--json] [--all]      discover known source paths
  aperture-sensor capabilities [--json]       declared endpoint coverage matrix
  aperture-sensor rules check|list|test       validate, list, or fixture-test detection rules
  aperture-sensor doctor                      config / sources / state health
  aperture-sensor capture keygen              generate an ML-KEM-1024 capture keypair
  aperture-sensor validate <batch.json>       validate an ingest batch against schema v1/v2

Push configuration (env):
  APERTURE_SERVER_URL       https://… (loopback http allowed for dev)
  APERTURE_TOKEN            per-sensor bearer token
  APERTURE_INGEST_PUBLIC_KEY  base64 ML-KEM-1024 server ingest key (required)
  APERTURE_USER_EMAIL       attribution identity override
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
	smalladapters.Continue{},
	smalladapters.Amp{},
	smalladapters.LMStudio{},
	finaladapters.Qwen{},
	finaladapters.Kiro{},
	finaladapters.OpenHands{},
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
	var warnings []string
	var bySource [][]contract.Session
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
		sessions, err := a.Scan(sources.ScanOpts{
			SinceMillis: sinceMS,
			Attribution: sources.LocalAttribution(a.Slug()),
		})
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", a.Slug(), err))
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
		return nil, warnings, fmt.Errorf("collected batch failed schema validation: %w", err)
	}
	return batch, warnings, nil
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
	if err := fs.Parse(args); err != nil {
		return err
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
	if *findingsOut {
		findings, err = localObserveFindings(batch, ruleDirs, *noBuiltinRules)
		if err != nil {
			return err
		}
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
	batch, warnings, err := collect(since)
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
	if installed, _, _ := collector.Status(); installed {
		_ = collector.Repair(collector.Options{})
	}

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
	if err := client.SendCheckin(ck); err != nil {
		fmt.Fprintln(os.Stderr, "warning: checkin failed:", err)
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
		interval := fs.Int("interval", 30, "push interval minutes")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		env := map[string]string{}
		for _, k := range []string{"APERTURE_SERVER_URL", "APERTURE_TOKEN", "APERTURE_INGEST_PUBLIC_KEY", "APERTURE_USER_EMAIL"} {
			if v := os.Getenv(k); v != "" {
				env[k] = v
			}
		}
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
		if err := collector.Repair(collector.Options{}); err != nil {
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := enforce.DefaultPolicy()
	p.Mode = *mode
	e := enforce.NewEngine(p)
	token := os.Getenv("APERTURE_ENFORCE_TOKEN")
	addr, stop, err := e.Serve(token, *port)
	if err != nil {
		return err
	}
	defer stop()
	fmt.Printf("enforcement endpoint: http://%s/decide (mode=%s, fail-closed)\n", addr, *mode)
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

func cmdHooks(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("hooks: install|uninstall [--tool claude|codex|gemini|opencode|all]")
	}
	fs := flag.NewFlagSet("hooks", flag.ContinueOnError)
	tool := fs.String("tool", "claude", "claude|codex|gemini|opencode|all")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	endpoint := os.Getenv("APERTURE_ENFORCE_ENDPOINT")
	if endpoint == "" {
		endpoint = "http://127.0.0.1:8790"
	}
	token := os.Getenv("APERTURE_ENFORCE_TOKEN")
	tools := []string{*tool}
	if *tool == "all" {
		tools = []string{"claude", "codex", "gemini", "opencode"}
	}
	for _, t := range tools {
		var err error
		switch args[0] {
		case "install":
			switch t {
			case "claude":
				settings := filepath.Join(home, ".claude", "settings.json")
				fmt.Println("NOTE: this writes ~/.claude/settings.json (opt-in agent-config modification).")
				err = hooksinstall.InstallClaude(settings, endpoint, token)
				if err == nil {
					fmt.Printf("PreToolUse hook installed → %s/decide (fail-closed: unreachable endpoint ⇒ ask)\n", endpoint)
				}
			case "codex":
				p := filepath.Join(home, ".codex", "hooks.json")
				fmt.Println("NOTE: this writes ~/.codex/hooks.json (opt-in agent-config modification).")
				fmt.Println("NOTE: Codex requires trust review — run /hooks in Codex and trust the aperture hook before it runs.")
				err = hooksinstall.InstallCodex(p, endpoint, token)
				if err == nil {
					fmt.Printf("PreToolUse hook installed → %s/decide (fail-closed; holds render as deny + STEP_UP instruction)\n", endpoint)
				}
			case "gemini":
				p := filepath.Join(home, ".gemini", "settings.json")
				fmt.Println("NOTE: this writes ~/.gemini/settings.json (opt-in agent-config modification).")
				err = hooksinstall.InstallGemini(p, endpoint, token)
				if err == nil {
					fmt.Printf("BeforeTool hook installed → %s/decide (script errors exit 2 = block; harness crash/timeout is fail-open in Gemini itself)\n", endpoint)
				}
			case "opencode":
				cfg := filepath.Join(home, ".config", "opencode")
				fmt.Println("NOTE: this writes ~/.config/opencode/plugin/aperture-decision.js and registers it in opencode.json (opt-in).")
				err = hooksinstall.InstallOpenCode(cfg, endpoint, token)
				if err == nil {
					fmt.Printf("decision plugin installed → %s/decide (v1+v2 API; fail-closed)\n", endpoint)
				}
			default:
				return fmt.Errorf("hooks: unknown tool %q (claude|codex|gemini|opencode|all)", t)
			}
		case "uninstall":
			switch t {
			case "claude":
				err = hooksinstall.UninstallClaude(filepath.Join(home, ".claude", "settings.json"))
			case "codex":
				err = hooksinstall.UninstallCodex(filepath.Join(home, ".codex", "hooks.json"))
			case "gemini":
				err = hooksinstall.UninstallGemini(filepath.Join(home, ".gemini", "settings.json"))
			case "opencode":
				err = hooksinstall.UninstallOpenCode(filepath.Join(home, ".config", "opencode"))
			default:
				return fmt.Errorf("hooks: unknown tool %q (claude|codex|gemini|opencode|all)", t)
			}
			if err == nil {
				fmt.Printf("Aperture %s hook removed; other hooks untouched\n", t)
			}
		default:
			return fmt.Errorf("hooks: unknown subcommand %q", args[0])
		}
		if err != nil {
			return err
		}
	}
	return nil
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
	fmt.Printf("%-20s %-8s %-5s %-9s %-7s %s\n", "AGENT", "FORENSIC", "LIVE", "PRE-ACT", "MANAGED", "VERIFICATION")
	yes := func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	}
	for _, s := range list {
		fmt.Printf("%-20s %-8s %-5s %-9s %-7s %s\n",
			s.Agent, yes(s.Forensic), yes(s.LiveCapture), yes(s.PreAction), yes(s.Managed), s.Verification)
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
