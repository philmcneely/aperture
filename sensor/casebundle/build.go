package casebundle

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aperture-security/aperture/sensor/contract"
	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/rules"
)

var caseIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func sha512Hex(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

func encodeRecords[T any](records []T) ([]byte, int, error) {
	var out strings.Builder
	for _, record := range records {
		line, err := json.Marshal(record)
		if err != nil {
			return nil, 0, err
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	return []byte(out.String()), len(records), nil
}

// BuildFromBatch creates a new case bundle. Output is written to a sibling
// temp directory and renamed into place only after every file and manifest
// succeeds. Manifests are always SHA-512 indexed; optional ML-DSA-65
// signatures use the supplied 32-byte seed without persisting it.
func BuildFromBatch(batch *contract.IngestBatch, findings []rules.LocalFinding, opts BuildOptions) (*BuildResult, error) {
	if !caseIDRe.MatchString(opts.CaseID) {
		return nil, fmt.Errorf("case id must match %s", caseIDRe.String())
	}
	if opts.OutDir == "" {
		return nil, fmt.Errorf("output directory is required")
	}
	if _, err := os.Lstat(opts.OutDir); err == nil {
		return nil, fmt.Errorf("output directory already exists: %s", opts.OutDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	mode := opts.EvidenceMode
	if mode == "" {
		mode = "none"
	}
	if mode != "none" && mode != "redacted" && mode != "raw" {
		return nil, fmt.Errorf("evidence mode must be none|redacted|raw")
	}
	created := opts.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	if len(opts.SigningSeed) > 0 && len(opts.SigningSeed) != 32 {
		return nil, fmt.Errorf("signing seed must contain exactly 32 bytes")
	}

	sessions := make([]SeedRecord, 0, len(batch.Sessions))
	events := make([]EventRecord, 0)
	for _, s := range batch.Sessions {
		sessions = append(sessions, SeedRecord{
			SessionID: s.SessionID, ExternalSessionID: s.ExternalSessionID,
			ToolSlug: s.Attribution.ToolSlug, AgentID: s.Attribution.AgentID,
			UserEmail: s.Attribution.UserEmail, MachineID: s.Attribution.MachineID,
			Hostname: s.Attribution.Hostname, StartedAt: s.StartedAt,
			EndedAt: s.EndedAt, RepoRemote: s.RepoRemote, GitBranch: s.GitBranch,
			ParentSessionID: s.ParentSessionID, SessionTreeID: s.SessionTreeID,
			SubAgentID: s.SubAgentID, Tags: append([]string(nil), s.Tags...),
		})
		for _, a := range s.Actions {
			events = append(events, EventRecord{
				ActionEvent: a, ToolSlug: s.Attribution.ToolSlug,
				ExternalSessionID: s.ExternalSessionID,
				UserEmail:         s.Attribution.UserEmail,
				MachineID:         s.Attribution.MachineID,
				Hostname:          s.Attribution.Hostname,
			})
		}
	}
	sort.SliceStable(sessions, func(i, j int) bool { return sessions[i].SessionID < sessions[j].SessionID })
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].SessionID != events[j].SessionID {
			return events[i].SessionID < events[j].SessionID
		}
		if events[i].TS != events[j].TS {
			return events[i].TS < events[j].TS
		}
		if events[i].Seq != events[j].Seq {
			return events[i].Seq < events[j].Seq
		}
		return events[i].EventID < events[j].EventID
	})
	sortedFindings := append([]rules.LocalFinding(nil), findings...)
	sort.SliceStable(sortedFindings, func(i, j int) bool {
		if sortedFindings[i].SessionID != sortedFindings[j].SessionID {
			return sortedFindings[i].SessionID < sortedFindings[j].SessionID
		}
		if sortedFindings[i].RuleID != sortedFindings[j].RuleID {
			return sortedFindings[i].RuleID < sortedFindings[j].RuleID
		}
		return sortedFindings[i].EventID < sortedFindings[j].EventID
	})

	parent := filepath.Dir(filepath.Clean(opts.OutDir))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(parent, ".aperture-case-*")
	if err != nil {
		return nil, err
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o700); err != nil {
		return nil, err
	}

	result := &BuildResult{CaseID: opts.CaseID, OutDir: opts.OutDir, Sessions: len(sessions), Events: len(events), Findings: len(sortedFindings), Signed: len(opts.SigningSeed) > 0}
	manifest := Manifest{
		SchemaVersion: SchemaVersion, CaseID: opts.CaseID,
		CreatedAt: created.UTC().Format(time.RFC3339Nano),
		Tool:      ToolName, ToolVersion: ToolVersion, EvidenceMode: mode,
	}
	addFile := func(name, kind string, data []byte, records int, extra ManifestEntry) error {
		target := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return err
		}
		entry := extra
		entry.Path = name
		entry.Kind = kind
		entry.SHA512 = sha512Hex(data)
		entry.Bytes = int64(len(data))
		entry.Records = records
		manifest.Files = append(manifest.Files, entry)
		return nil
	}

	sessionBytes, sessionCount, err := encodeRecords(sessions)
	if err != nil {
		return nil, err
	}
	eventBytes, eventCount, err := encodeRecords(events)
	if err != nil {
		return nil, err
	}
	findingBytes, findingCount, err := encodeRecords(sortedFindings)
	if err != nil {
		return nil, err
	}
	if err := addFile("sessions.ndjson", "sessions", sessionBytes, sessionCount, ManifestEntry{}); err != nil {
		return nil, err
	}
	if err := addFile("events.ndjson", "events", eventBytes, eventCount, ManifestEntry{}); err != nil {
		return nil, err
	}
	if err := addFile("findings.ndjson", "findings", findingBytes, findingCount, ManifestEntry{}); err != nil {
		return nil, err
	}

	if mode != "none" {
		seen := map[string]bool{}
		for _, ev := range events {
			if ev.SourceRef == nil || ev.SourceRef.SourcePath == "" || seen[ev.SourceRef.SourcePath] {
				continue
			}
			seen[ev.SourceRef.SourcePath] = true
			if result.EvidenceFiles >= maxEvidenceFiles {
				result.Warnings = append(result.Warnings, "evidence file limit reached; remaining refs not copied")
				break
			}
			path := ev.SourceRef.SourcePath
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				result.Warnings = append(result.Warnings, "evidence skipped (missing, non-regular, or symlink): "+path)
				continue
			}
			if info.Size() > maxEvidenceBytes {
				result.Warnings = append(result.Warnings, "evidence skipped (exceeds 16 MiB): "+path)
				continue
			}
			original, err := os.ReadFile(path)
			if err != nil {
				result.Warnings = append(result.Warnings, "evidence skipped (unreadable): "+path)
				continue
			}
			sourceHash := sha512Hex(original)
			copied := original
			ext := ".raw"
			if mode == "redacted" {
				if !utf8.Valid(original) {
					result.Warnings = append(result.Warnings, "evidence skipped (redacted mode requires UTF-8 text): "+path)
					continue
				}
				copied = []byte(redact.Text(string(original)))
				ext = ".redacted.txt"
			}
			name := "evidence/ev_" + sourceHash[:16] + ext
			if err := addFile(name, "evidence", copied, 0, ManifestEntry{SourcePath: path, SourceSHA512: sourceHash}); err != nil {
				return nil, err
			}
			result.EvidenceFiles++
		}
	}

	var keyPair *apcrypto.SignKeyPair
	if len(opts.SigningSeed) == 32 {
		keyPair, err = apcrypto.GenerateSignKeyFromSeed(apcrypto.MLDSA65, opts.SigningSeed)
		if err != nil {
			return nil, err
		}
		if err := addFile(SigningPublicFile, "signing-public-key", keyPair.PublicBytes(), 0, ManifestEntry{}); err != nil {
			return nil, err
		}
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := os.WriteFile(filepath.Join(tmp, ManifestFile), manifestBytes, 0o600); err != nil {
		return nil, err
	}
	if keyPair != nil {
		sig, err := keyPair.Sign(manifestBytes)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(tmp, SignatureFile), sig, 0o600); err != nil {
			return nil, err
		}
	}
	if err := os.Rename(tmp, opts.OutDir); err != nil {
		return nil, err
	}
	renamed = true
	return result, nil
}
