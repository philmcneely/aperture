package contract

import (
	"path/filepath"
	"testing"
)

const fixtureDir = "../../contract/events"

func TestValidFixture(t *testing.T) {
	b, err := LoadBatch(filepath.Join(fixtureDir, "batch-valid-001.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Sessions) != 1 || len(b.Sessions[0].Actions) != 4 {
		t.Fatalf("unexpected fixture shape: %d sessions", len(b.Sessions))
	}
}

func TestValidV2Fixture(t *testing.T) {
	b, err := LoadBatch(filepath.Join(fixtureDir, "batch-valid-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if b.SchemaVersion != 2 || len(b.Sessions) != 1 || len(b.Sessions[0].Actions) != 7 {
		t.Fatalf("unexpected v2 fixture shape: v%d sessions=%d", b.SchemaVersion, len(b.Sessions))
	}
	a := b.Sessions[0].Actions[1]
	if a.EventType != "command.exec" || a.ToolCallID != "call_v2_2" || a.CommandDialect != "posix" {
		t.Fatalf("v2 action metadata missing: %+v", a)
	}
	if a.SourceRef == nil || a.SourceRef.RecordIndex == nil || *a.SourceRef.RecordIndex != 1 {
		t.Fatalf("v2 source reference missing: %+v", a.SourceRef)
	}
	result := b.Sessions[0].Actions[2]
	if result.EventType != "command.result" || result.ExitCode == nil || *result.ExitCode != 0 ||
		result.DurationMS == nil || *result.DurationMS != 5000 {
		t.Fatalf("v2 result metadata wrong: %+v", result)
	}
}

func TestV2ValidationRejectsMissingEventTypeAndBadProvenance(t *testing.T) {
	path := filepath.Join(fixtureDir, "batch-valid-v2.json")
	b, err := LoadBatch(path)
	if err != nil {
		t.Fatal(err)
	}
	b.Sessions[0].Actions[0].EventType = ""
	if err := Validate(b); err == nil {
		t.Fatal("v2 action without eventType must be rejected")
	}

	bad, err := LoadBatch(path)
	if err != nil {
		t.Fatal(err)
	}
	bad.Sessions[0].Actions[0].SourceRef.RecordSHA256 = "not-a-digest"
	if err := Validate(bad); err == nil {
		t.Fatal("invalid sourceRef digest must be rejected")
	}

	badRef, err := LoadBatch(path)
	if err != nil {
		t.Fatal(err)
	}
	idx := -1
	badRef.Sessions[0].Actions[0].SourceRef.RecordIndex = &idx
	if err := Validate(badRef); err == nil {
		t.Fatal("negative sourceRef recordIndex must be rejected")
	}
}

func TestActionDefaults(t *testing.T) {
	cases := map[string]string{
		"bash":   "command.exec",
		"edit":   "file.write",
		"write":  "file.write",
		"read":   "file.read",
		"fetch":  "network.indicator",
		"mcp":    "tool.call",
		"search": "tool.call",
	}
	for kind, want := range cases {
		if got := DefaultEventType(kind); got != want {
			t.Fatalf("%s -> %s, want %s", kind, got, want)
		}
	}
	a := ActionEvent{Kind: "bash"}
	ApplyActionDefaults(&a, "artifact")
	if a.EventType != "command.exec" || a.SourceType != "artifact" || a.Confidence != "high" {
		t.Fatalf("defaults not applied: %+v", a)
	}
}

func TestInvalidFixturesRejected(t *testing.T) {
	for _, name := range []string{
		"batch-invalid-kind.json",       // kind "shell" not in taxonomy
		"batch-invalid-raw-secret.json", // unmasked credential value
	} {
		if _, err := LoadBatch(filepath.Join(fixtureDir, name)); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestBoundsEnforced(t *testing.T) {
	b, err := LoadBatch(filepath.Join(fixtureDir, "batch-valid-001.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Over-long redacted input must fail (on-device redaction bound).
	long := make([]byte, 501)
	for i := range long {
		long[i] = 'x'
	}
	b.Sessions[0].Actions[1].Input = string(long)
	if err := Validate(b); err == nil {
		t.Fatal("input >500 chars must be rejected")
	}
}
