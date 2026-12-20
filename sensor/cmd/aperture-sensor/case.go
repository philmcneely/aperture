package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/casebundle"
	"github.com/aperture-security/aperture/sensor/contract"
	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
	"github.com/aperture-security/aperture/sensor/records"
	"github.com/aperture-security/aperture/sensor/rules"
)

func cmdCase(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("case: build|verify|keygen")
	}
	switch args[0] {
	case "build":
		return cmdCaseBuild(args[1:])
	case "verify":
		return cmdCaseVerify(args[1:])
	case "keygen":
		return cmdCaseKeygen(args[1:])
	default:
		return fmt.Errorf("case: unknown subcommand %q", args[0])
	}
}

func loadCaseInputs(files []string) ([]contract.Session, []rules.LocalFinding, error) {
	var sessions []contract.Session
	var findings []rules.LocalFinding
	sessionIndex := map[string]int{}
	addSession := func(s contract.Session) {
		if idx, ok := sessionIndex[s.SessionID]; ok {
			sessions[idx] = mergeCaseSession(sessions[idx], s)
			return
		}
		sessionIndex[s.SessionID] = len(sessions)
		sessions = append(sessions, s)
	}
	addEvent := func(ev contract.ActionEvent) error {
		if ev.EventID == "" || ev.SessionID == "" {
			return fmt.Errorf("event record requires eventId and sessionId")
		}
		idx, ok := sessionIndex[ev.SessionID]
		if !ok {
			// Standalone event stream: synthesize minimal session context.
			addSession(contract.Session{
				SessionID: ev.SessionID, ExternalSessionID: ev.SessionID,
				StartedAt: ev.TS, Turns: []contract.Turn{},
			})
			idx = sessionIndex[ev.SessionID]
		}
		for _, existing := range sessions[idx].Actions {
			if existing.EventID == ev.EventID {
				return nil
			}
		}
		sessions[idx].Actions = append(sessions[idx].Actions, ev)
		if ev.TS != "" && (sessions[idx].StartedAt == "" || ev.TS < sessions[idx].StartedAt) {
			sessions[idx].StartedAt = ev.TS
		}
		return nil
	}
	addFinding := func(f rules.LocalFinding) {
		if f.RuleID == "" || f.SessionID == "" {
			return
		}
		findings = append(findings, f)
	}

	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, nil, err
		}
		if len(data) > 64*1024*1024 {
			return nil, nil, fmt.Errorf("%s: input exceeds 64 MiB", file)
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 {
			continue
		}
		// Whole-file scan output or batch JSON.
		if trimmed[0] == '{' && json.Valid(trimmed) {
			var probe map[string]json.RawMessage
			if err := json.Unmarshal(trimmed, &probe); err == nil {
				if rawBatch, ok := probe["batch"]; ok {
					var batch contract.IngestBatch
					if err := json.Unmarshal(rawBatch, &batch); err != nil {
						return nil, nil, fmt.Errorf("%s: batch: %w", file, err)
					}
					if err := contract.Validate(&batch); err != nil {
						return nil, nil, fmt.Errorf("%s: batch invalid: %w", file, err)
					}
					for _, s := range batch.Sessions {
						addSession(s)
					}
					if rawFindings, ok := probe["findings"]; ok {
						var fs []rules.LocalFinding
						if err := json.Unmarshal(rawFindings, &fs); err != nil {
							return nil, nil, fmt.Errorf("%s: findings: %w", file, err)
						}
						for _, f := range fs {
							addFinding(f)
						}
					}
					continue
				}
				if _, ok := probe["sessions"]; ok {
					var batch contract.IngestBatch
					if err := json.Unmarshal(trimmed, &batch); err != nil {
						return nil, nil, fmt.Errorf("%s: batch: %w", file, err)
					}
					if err := contract.Validate(&batch); err != nil {
						return nil, nil, fmt.Errorf("%s: batch invalid: %w", file, err)
					}
					for _, s := range batch.Sessions {
						addSession(s)
					}
					continue
				}
			}
		}

		// NDJSON record stream.
		lines := bytes.Split(trimmed, []byte{'\n'})
		for i, line := range lines {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var envelope struct {
				Type    string                `json:"type"`
				Session *contract.Session     `json:"session"`
				Event   *contract.ActionEvent `json:"event"`
				Finding *rules.LocalFinding   `json:"finding"`
			}
			var generic map[string]json.RawMessage
			if err := json.Unmarshal(line, &generic); err != nil {
				return nil, nil, fmt.Errorf("%s line %d: invalid JSON: %w", file, i+1, err)
			}
			var recordProbe struct {
				RecordType string `json:"recordType"`
			}
			if err := json.Unmarshal(line, &recordProbe); err != nil {
				return nil, nil, fmt.Errorf("%s line %d: %w", file, i+1, err)
			}
			if recordProbe.RecordType != "" {
				env, err := records.DecodeEnvelope(line)
				if err != nil {
					return nil, nil, fmt.Errorf("%s line %d: %w", file, i+1, err)
				}
				switch env.RecordType {
				case records.RecordSession:
					var sd records.SessionData
					if err := json.Unmarshal(env.Data, &sd); err != nil {
						return nil, nil, fmt.Errorf("%s line %d: record session: %w", file, i+1, err)
					}
					addSession(sd.Contract(nil))
				case records.RecordEvent:
					var ev contract.ActionEvent
					if err := json.Unmarshal(env.Data, &ev); err != nil {
						return nil, nil, fmt.Errorf("%s line %d: record event: %w", file, i+1, err)
					}
					if err := addEvent(ev); err != nil {
						return nil, nil, fmt.Errorf("%s line %d: %w", file, i+1, err)
					}
				case records.RecordFinding:
					var f rules.LocalFinding
					if err := json.Unmarshal(env.Data, &f); err != nil {
						return nil, nil, fmt.Errorf("%s line %d: record finding: %w", file, i+1, err)
					}
					addFinding(f)
				case records.RecordScanSummary, records.RecordIndicator, records.RecordEnforcement:
					// Envelope metadata only for case datasets.
				}
				continue
			}
			if err := json.Unmarshal(line, &envelope); err != nil {
				return nil, nil, fmt.Errorf("%s line %d: %w", file, i+1, err)
			}
			switch {
			case envelope.Finding != nil:
				addFinding(*envelope.Finding)
			case envelope.Session != nil && envelope.Event != nil:
				addSession(*envelope.Session)
				if err := addEvent(*envelope.Event); err != nil {
					return nil, nil, fmt.Errorf("%s line %d: %w", file, i+1, err)
				}
			case envelope.Session != nil:
				addSession(*envelope.Session)
			case envelope.Event != nil:
				if err := addEvent(*envelope.Event); err != nil {
					return nil, nil, fmt.Errorf("%s line %d: %w", file, i+1, err)
				}
			case envelope.Type == "finding":
				return nil, nil, fmt.Errorf("%s line %d: finding envelope requires finding payload", file, i+1)
			default:
				if _, ok := generic["ruleId"]; ok {
					var f rules.LocalFinding
					if err := json.Unmarshal(line, &f); err != nil {
						return nil, nil, err
					}
					addFinding(f)
				} else if _, ok := generic["eventId"]; ok {
					var ev contract.ActionEvent
					if err := json.Unmarshal(line, &ev); err != nil {
						return nil, nil, err
					}
					if err := addEvent(ev); err != nil {
						return nil, nil, fmt.Errorf("%s line %d: %w", file, i+1, err)
					}
				} else if _, ok := generic["startedAt"]; ok {
					var s contract.Session
					if err := json.Unmarshal(line, &s); err != nil {
						return nil, nil, err
					}
					addSession(s)
				} else {
					return nil, nil, fmt.Errorf("%s line %d: unrecognized record", file, i+1)
				}
			}
		}
	}
	// Dedupe findings by rule/session/event/citation set.
	seen := map[string]bool{}
	var unique []rules.LocalFinding
	for _, f := range findings {
		raw, _ := json.Marshal(f)
		key := string(raw)
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, f)
	}
	return sessions, unique, nil
}

func mergeCaseSession(a, b contract.Session) contract.Session {
	seen := map[string]bool{}
	for _, ev := range a.Actions {
		seen[ev.EventID] = true
	}
	for _, ev := range b.Actions {
		if !seen[ev.EventID] {
			a.Actions = append(a.Actions, ev)
		}
	}
	if a.Attribution.ToolSlug == "" {
		a.Attribution = b.Attribution
	}
	if a.ExternalSessionID == "" || a.ExternalSessionID == a.SessionID {
		a.ExternalSessionID = b.ExternalSessionID
	}
	if a.StartedAt == "" {
		a.StartedAt = b.StartedAt
	}
	return a
}

func loadSigningSeed(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("signing key file must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("signing key file permissions must be 0600 (or stricter)")
	}
	if info.Size() > 512 {
		return nil, fmt.Errorf("signing key file is too large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != 32 {
		return nil, fmt.Errorf("signing key file must contain base64 of a 32-byte ML-DSA-65 seed")
	}
	return seed, nil
}

func loadCasePublicKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("public key file must be a regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) == 1952 {
		return raw, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(decoded) == 0 {
		return nil, fmt.Errorf("public key must be raw ML-DSA-65 bytes or base64")
	}
	return decoded, nil
}

func cmdCaseBuild(args []string) error {
	var caseID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		caseID = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("case build", flag.ContinueOnError)
	caseIDFlag := fs.String("case-id", "", "case identifier")
	var from stringList
	fs.Var(&from, "from", "scan/findings JSON or NDJSON input (repeatable)")
	out := fs.String("out", "", "new output directory")
	evidence := fs.String("evidence", "none", "none | redacted | raw (raw is explicit local-only)")
	signingKeyFile := fs.String("signing-key-file", "", "base64 ML-DSA-65 seed file (mode 0600)")
	createdAt := fs.String("created-at", "", "RFC3339 timestamp override")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *caseIDFlag != "" {
		caseID = *caseIDFlag
	}
	if caseID == "" || *out == "" || len(from) == 0 {
		return fmt.Errorf("case build: --case-id (or positional), --from, and --out are required")
	}
	sessions, findings, err := loadCaseInputs(from)
	if err != nil {
		return err
	}
	opts := casebundle.BuildOptions{CaseID: caseID, OutDir: *out, EvidenceMode: *evidence}
	if *createdAt != "" {
		t, err := time.Parse(time.RFC3339Nano, *createdAt)
		if err != nil {
			return fmt.Errorf("case build: --created-at must be RFC3339")
		}
		opts.CreatedAt = t
	}
	if *signingKeyFile != "" {
		opts.SigningSeed, err = loadSigningSeed(*signingKeyFile)
		if err != nil {
			return err
		}
	}
	result, err := casebundle.BuildFromBatch(&contract.IngestBatch{Sessions: sessions}, findings, opts)
	if err != nil {
		return err
	}
	if *jsonOut {
		return emitJSON(result)
	}
	fmt.Printf("case built: %s -> %s\n", result.CaseID, result.OutDir)
	fmt.Printf("  sessions=%d events=%d findings=%d evidence=%d signed=%v\n", result.Sessions, result.Events, result.Findings, result.EvidenceFiles, result.Signed)
	for _, w := range result.Warnings {
		fmt.Println("  warning:", w)
	}
	return nil
}

func cmdCaseVerify(args []string) error {
	var dir string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		dir = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("case verify", flag.ContinueOnError)
	dirFlag := fs.String("dir", "", "case bundle directory")
	publicKeyFile := fs.String("public-key", "", "trusted ML-DSA-65 public key file")
	requireSig := fs.Bool("require-signature", false, "fail unless a signature is present and verified")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dirFlag != "" {
		dir = *dirFlag
	}
	if dir == "" {
		return fmt.Errorf("case verify: bundle directory required")
	}
	var key []byte
	var err error
	if *publicKeyFile != "" {
		key, err = loadCasePublicKey(*publicKeyFile)
		if err != nil {
			return err
		}
	}
	result, err := casebundle.Verify(dir, key)
	if err != nil {
		return err
	}
	if *requireSig && !result.Signed {
		return fmt.Errorf("case verify: signature required but bundle is unsigned")
	}
	if *jsonOut {
		return emitJSON(result)
	}
	fmt.Printf("case verified: %s\n", result.CaseID)
	fmt.Printf("  integrity=valid files=%d records=%d evidence=%s signed=%v trusted=%v\n", result.Files, result.Records, result.EvidenceMode, result.Signed, result.Trusted)
	for _, w := range result.Warnings {
		fmt.Println("  warning:", w)
	}
	return nil
}

func cmdCaseKeygen(args []string) error {
	fs := flag.NewFlagSet("case keygen", flag.ContinueOnError)
	seedFile := fs.String("seed-file", "", "new base64 ML-DSA-65 seed file (mode 0600)")
	pubFile := fs.String("public-key-file", "", "new raw ML-DSA-65 public key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *seedFile == "" || *pubFile == "" {
		return fmt.Errorf("case keygen: --seed-file and --public-key-file are required")
	}
	kp, err := apcrypto.GenerateSignKey(apcrypto.MLDSA65)
	if err != nil {
		return err
	}
	for _, p := range []string{*seedFile, *pubFile} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("case keygen: refusing to overwrite %s", p)
		}
	}
	if err := os.MkdirAll(filepath.Dir(*seedFile), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*pubFile), 0o700); err != nil {
		return err
	}
	seedData := base64.StdEncoding.EncodeToString(kp.PrivateSeed()) + "\n"
	if err := os.WriteFile(*seedFile, []byte(seedData), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(*pubFile, kp.PublicBytes(), 0o600); err != nil {
		return err
	}
	fmt.Printf("case signing key generated:\n  seed file: %s (mode 0600; store in vault)\n  public key: %s\n", *seedFile, *pubFile)
	return nil
}
