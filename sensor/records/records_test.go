package records

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/indicators"
	"github.com/aperture-security/aperture/sensor/rules"
)

func fixtureBatch(t *testing.T) *contract.IngestBatch {
	t.Helper()
	batch, err := contract.LoadBatch(filepath.Join("..", "..", "contract", "events", "batch-valid-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	return batch
}

func fixtureFindings(batch *contract.IngestBatch) []rules.LocalFinding {
	eventID := batch.Sessions[0].Actions[0].EventID
	return []rules.LocalFinding{{
		RuleID: "core.destructive_call", RuleVersion: "1.0", Severity: "high", Title: "test",
		SessionID: batch.Sessions[0].SessionID, ExternalSessionID: batch.Sessions[0].ExternalSessionID,
		ToolSlug: batch.Sessions[0].Attribution.ToolSlug, MachineID: batch.Sessions[0].Attribution.MachineID,
		AgentID: batch.Sessions[0].Attribution.AgentID, EventID: eventID, EventIDs: []string{eventID},
	}}
}

func TestFromBatchSchemaOrderingAndRoundTrip(t *testing.T) {
	batch := fixtureBatch(t)
	findings := fixtureFindings(batch)
	observed := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	rawWarningSecret := "sk-" + strings.Repeat("B", 32)
	envs, err := FromBatch(batch, findings, BatchOptions{
		RunID: "run_test_fixed", ObservedAt: observed, Warnings: []string{"upsert " + rawWarningSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(envs) != 1+1+len(batch.Sessions[0].Actions)+1 {
		t.Fatalf("unexpected record count: %d", len(envs))
	}
	if envs[0].RecordType != RecordScanSummary || envs[1].RecordType != RecordSession {
		t.Fatalf("summary/session ordering wrong: %s %s", envs[0].RecordType, envs[1].RecordType)
	}
	for i, env := range envs {
		if env.SchemaVersion != SchemaVersion || env.RunID != "run_test_fixed" {
			t.Fatalf("envelope %d metadata wrong: %+v", i, env)
		}
		if env.RecordID == "" || !strings.HasPrefix(env.RecordID, "rec_") {
			t.Fatalf("envelope %d record id wrong: %s", i, env.RecordID)
		}
		if env.ObservedAt != observed.Format(time.RFC3339Nano) {
			t.Fatalf("envelope %d observedAt wrong: %s", i, env.ObservedAt)
		}
		if env.Endpoint.MachineID != batch.Attribution.MachineID ||
			env.Endpoint.Hostname != batch.Attribution.Hostname ||
			env.Endpoint.UserEmail != batch.Attribution.UserEmail ||
			env.Endpoint.OS != runtime.GOOS {
			t.Fatalf("envelope %d endpoint wrong: %+v", i, env.Endpoint)
		}
		if env.Redaction.Status != "redacted" || env.Redaction.RawContentIncluded {
			t.Fatalf("envelope %d redaction wrong: %+v", i, env.Redaction)
		}
		if err := ValidateEnvelope(&env); err != nil {
			t.Fatalf("envelope %d invalid: %v", i, err)
		}
	}
	var summary SummaryData
	if err := json.Unmarshal(envs[0].Data, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Sessions != 1 || summary.Actions != len(batch.Sessions[0].Actions) || summary.Findings != 1 {
		t.Fatalf("summary counts wrong: %+v", summary)
	}
	if strings.Contains(string(envs[0].Data), rawWarningSecret) || !strings.Contains(string(envs[0].Data), "…") {
		t.Fatalf("warning leaked raw secret: %s", envs[0].Data)
	}
	var gotSess SessionData
	if err := json.Unmarshal(envs[1].Data, &gotSess); err != nil {
		t.Fatal(err)
	}
	if gotSess.SessionID != batch.Sessions[0].SessionID || len(gotSess.Turns) != len(batch.Sessions[0].Turns) {
		t.Fatalf("session record wrong: %+v", gotSess)
	}
	eventEnvs := Select(envs, EmitEvents)
	if len(eventEnvs) != 1+len(batch.Sessions[0].Actions) {
		t.Fatalf("events selection wrong: %d", len(eventEnvs))
	}
	var okSourceRef bool
	for _, env := range eventEnvs {
		if env.RecordType == RecordEvent && env.SourceRef != nil && env.SourceRef.SourcePath != "" {
			okSourceRef = true
		}
	}
	if !okSourceRef {
		t.Fatal("event envelope top-level sourceRef missing")
	}
	if got := len(Select(envs, EmitFindings)); got != 1 {
		t.Fatalf("findings selection wrong: %d", got)
	}
	if got := len(Select(envs, EmitSummary)); got != 1 {
		t.Fatalf("summary selection wrong: %d", got)
	}

	var buf bytes.Buffer
	if err := WriteNDJSON(&buf, envs); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte{'\n'})
	if len(lines) != len(envs) {
		t.Fatalf("line count wrong: %d", len(lines))
	}
	for i, line := range lines {
		round, err := DecodeEnvelope(line)
		if err != nil {
			t.Fatalf("line %d decode: %v", i, err)
		}
		if round.RecordID != envs[i].RecordID {
			t.Fatalf("roundtrip id mismatch at %d", i)
		}
	}
}

func TestFromBatchRedactsEventInputAndNeverMutatesSource(t *testing.T) {
	secret := "ghp_" + strings.Repeat("A", 36)
	attr := contract.Attribution{
		UserEmail: "u@example.com", MachineID: "m_records_test", Hostname: "host",
		AgentID: "claude-code:default", ToolSlug: "claude-code",
	}
	batch := &contract.IngestBatch{
		BatchID: "batch_records_redact", SchemaVersion: 2, Attribution: attr,
		PushedAt: "2026-12-20T10:00:00Z",
		Sessions: []contract.Session{{
			SessionID: "sess_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ExternalSessionID: "ext-redact",
			Attribution: attr, StartedAt: "2026-12-20T09:59:00Z",
			Turns: []contract.Turn{},
			Actions: []contract.ActionEvent{{
				EventID: "evt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SessionID: "sess_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				Seq: 0, TS: "2026-12-20T09:59:01Z", ToolName: "Bash", Kind: "bash", ToolClass: "write",
				Input: "export TOKEN=" + secret, EventType: "command.exec", SourceType: "artifact", Confidence: "high",
			}},
		}},
	}
	envs, err := FromBatch(batch, nil, BatchOptions{RunID: "run_redact_test", ObservedAt: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteNDJSON(&buf, envs); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), secret) || !strings.Contains(buf.String(), "…") {
		t.Fatalf("record stream leaked raw secret: %s", buf.String())
	}
	if batch.Sessions[0].Actions[0].Input != "export TOKEN="+secret {
		t.Fatal("FromBatch mutated source batch")
	}
}

func TestValidateRejectsBadEnvelopes(t *testing.T) {
	batch := fixtureBatch(t)
	envs, err := FromBatch(batch, nil, BatchOptions{RunID: "run_validate"})
	if err != nil {
		t.Fatal(err)
	}
	valid := envs[0]
	cases := map[string]func(*Envelope){
		"unknown type":       func(e *Envelope) { e.RecordType = "mystery" },
		"schema version":     func(e *Envelope) { e.SchemaVersion = 2 },
		"bad run id":         func(e *Envelope) { e.RunID = "../bad" },
		"missing endpoint":   func(e *Envelope) { e.Endpoint.Hostname = "" },
		"raw content":        func(e *Envelope) { e.Redaction.RawContentIncluded = true },
		"bad status":         func(e *Envelope) { e.Redaction.Status = "raw" },
		"bad observedAt":     func(e *Envelope) { e.ObservedAt = "yesterday" },
		"bad source sha":     func(e *Envelope) { e.SourceRef = &contract.SourceRef{RecordSHA256: "short"} },
		"non-object data":    func(e *Envelope) { e.Data = json.RawMessage(`[]`) },
		"invalid json data":  func(e *Envelope) { e.Data = json.RawMessage(`{`) },
		"missing source ref": func(e *Envelope) { e.RecordID = "" },
	}
	for name, mutate := range cases {
		env := valid
		mutate(&env)
		if err := ValidateEnvelope(&env); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
	if _, err := DecodeEnvelope([]byte(`{"recordType":"scan_summary","schemaVersion":1,"runId":"run_x","recordId":"rec_0123456789abcdef","observedAt":"2026-12-20T10:00:00Z","endpoint":{"machineId":"m","hostname":"h","userEmail":"u"},"redaction":{"status":"redacted","rawContentIncluded":false},"data":{},"unknown":true}`)); err == nil {
		t.Fatal("unknown envelope field must be rejected")
	}
}

func TestParseEmitAndEnforcement(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  EmitMask
	}{
		{"events", EmitEvents}, {"findings", EmitFindings}, {"indicators", EmitIndicators},
		{"summary", EmitSummary}, {"enforcement", EmitEnforcement}, {"all", EmitAll},
	} {
		got, err := ParseEmit(tc.value)
		if err != nil || got != tc.want {
			t.Fatalf("ParseEmit(%q) = %v, %v", tc.value, got, err)
		}
	}
	if _, err := ParseEmit("unsupported"); err == nil {
		t.Fatal("unsupported emit value must fail")
	}
	endpoint := Endpoint{MachineID: "m", Hostname: "h", UserEmail: "u@example.com"}
	envs, err := FromEnforcement([]EnforcementData{{
		AgentID: "claude-code:default", ToolName: "Bash", ToolClass: "write",
		Decision: "allow", Rule: "policy-allow", TS: "2026-12-20T10:00:00Z",
	}}, endpoint, "run_enf", time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC))
	if err != nil || len(envs) != 1 || envs[0].RecordType != RecordEnforcement {
		t.Fatalf("enforcement conversion failed: %v %+v", err, envs)
	}
	if _, err := FromEnforcement([]EnforcementData{{AgentID: "a"}}, endpoint, "run_enf", time.Now()); err == nil {
		t.Fatal("incomplete enforcement data must fail")
	}
}

func TestFromBatchEmitsIndicatorRecords(t *testing.T) {
	batch := fixtureBatch(t)
	ind := indicators.Indicator{
		Type: "domain", Value: "example[.]com", Count: 2,
		FirstSeen: "2026-12-20T09:59:01Z", LastSeen: "2026-12-20T09:59:02Z",
		Pivots: []indicators.Pivot{{EventID: batch.Sessions[0].Actions[0].EventID, SessionID: batch.Sessions[0].SessionID}},
	}
	envs, err := FromBatch(batch, nil, BatchOptions{RunID: "run_indicator_test", Indicators: []indicators.Indicator{ind}})
	if err != nil {
		t.Fatal(err)
	}
	selected := Select(envs, EmitIndicators)
	if len(selected) != 1 || selected[0].RecordType != RecordIndicator {
		t.Fatalf("indicator selection wrong: %+v", selected)
	}
	if err := ValidateEnvelope(&selected[0]); err != nil {
		t.Fatal(err)
	}
	var round indicators.Indicator
	if err := json.Unmarshal(selected[0].Data, &round); err != nil {
		t.Fatal(err)
	}
	if round.Type != ind.Type || round.Value != ind.Value || round.Count != 2 || len(round.Pivots) != 1 {
		t.Fatalf("indicator payload wrong: %+v", round)
	}
	if strings.Contains(string(selected[0].Data), "example.com?") {
		t.Fatal("indicator payload leaked raw URL")
	}
}

func TestFileSinkModeAndRotation(t *testing.T) {
	batch := fixtureBatch(t)
	envs, err := FromBatch(batch, fixtureFindings(batch), BatchOptions{RunID: "run_sink"})
	if err != nil {
		t.Fatal(err)
	}
	line0, _ := MarshalLine(&envs[0])
	line1, _ := MarshalLine(&envs[1])
	maxBytes := int64(len(line0) + len(line1)) // fits two records max
	path := filepath.Join(t.TempDir(), "nested", "records.ndjson")
	sink, err := NewFileSink(path, FileSinkOptions{MaxBytes: maxBytes, MaxBackups: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Write(envs); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("sink mode = %o, want 600", info.Mode().Perm())
		}
	}
	backups := 0
	for i := 1; i <= 4; i++ {
		candidate := path + "." + string(rune('0'+i))
		if _, err := os.Stat(candidate); err == nil {
			backups++
			data, _ := os.ReadFile(candidate)
			for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
				if _, err := DecodeEnvelope(line); err != nil {
					t.Fatalf("backup %d invalid: %v", i, err)
				}
			}
		}
	}
	if backups == 0 || backups > 2 {
		t.Fatalf("expected bounded rotation backups, got %d", backups)
	}
	data, _ := os.ReadFile(path)
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		if _, err := DecodeEnvelope(line); err != nil {
			t.Fatalf("active sink invalid: %v", err)
		}
	}

	// Symlink targets are refused.
	linkDir := t.TempDir()
	target := filepath.Join(linkDir, "target.ndjson")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(linkDir, "link.ndjson")
	if err := os.Symlink(target, link); err == nil {
		if _, err := NewFileSink(link, FileSinkOptions{}); err == nil {
			t.Fatal("symlink sink path must be refused")
		}
	}
	// A single line larger than the bound is rejected.
	tiny, err := NewFileSink(filepath.Join(t.TempDir(), "tiny.ndjson"), FileSinkOptions{MaxBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	if err := tiny.Write(envs[:1]); err == nil {
		t.Fatal("oversized record must be rejected")
	}
}
