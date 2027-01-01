package chain

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/records"
	"github.com/aperture-security/aperture/sensor/ship"
)

func testSpoolEnvelope(id, data string) records.Envelope {
	return records.Envelope{
		RecordType: records.RecordScanSummary, SchemaVersion: records.SchemaVersion,
		RunID: "run_verify_records", RecordID: id,
		ObservedAt: "2026-12-30T12:00:00.000Z",
		Endpoint:   records.Endpoint{MachineID: "machine-1", Hostname: "host", UserEmail: "u@example.com"},
		Redaction:  records.Redaction{Status: "redacted", RawContentIncluded: false},
		Data:       json.RawMessage(data),
	}
}

func openRecordVerifyFixture(t *testing.T) (*Ledger, []byte, string, []records.Envelope) {
	t.Helper()
	dir := t.TempDir()
	key, err := WriteKeyPair(filepath.Join(dir, DefaultSeedName), filepath.Join(dir, DefaultPublicName))
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.EnsureMeta(ChainID(key.PublicKey, "machine-1"), key.Fingerprint); err != nil {
		t.Fatal(err)
	}
	envs := []records.Envelope{
		testSpoolEnvelope("rec_0000000000000001", `{"sessions":1}`),
		testSpoolEnvelope("rec_0000000000000002", `{"sessions":2}`),
	}
	spoolDir := filepath.Join(dir, "spool")
	sp, err := ship.OpenSpool(spoolDir, ship.SpoolOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Append(envs); err != nil {
		t.Fatal(err)
	}
	for _, env := range envs {
		if _, err := ledger.AppendRecord(env); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := ledger.EnsureCheckpoint(key, time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	return ledger, key.PublicKey, spoolDir, envs
}

func TestVerifySpoolRecordsMatchesAndDetectsTamperOrMissing(t *testing.T) {
	ledger, pub, spoolDir, _ := openRecordVerifyFixture(t)
	defer ledger.Close()

	res, err := ledger.VerifySpoolRecords(spoolDir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.Matched != 2 || res.SpoolRecords != 2 || res.ChainRecordEntries != 2 || res.SpoolSegments != 1 || len(res.Errors) != 0 {
		t.Fatalf("valid spool/chain correlation wrong: %+v", res)
	}

	// Alter one spool line: the correlated chain digest must fail.
	sp, err := ship.OpenSpoolReadOnly(spoolDir, ship.SpoolOptions{})
	if err != nil {
		t.Fatal(err)
	}
	segments, err := sp.Segments()
	if err != nil || len(segments) != 1 {
		t.Fatalf("segments wrong: %+v err=%v", segments, err)
	}
	path := filepath.Join(spoolDir, segments[0].Name)
	envs := make([]records.Envelope, 0)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		env, err := records.DecodeEnvelope([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		envs = append(envs, env)
	}
	envs[0].Data = json.RawMessage(`{"sessions":99}`)
	var tampered []byte
	for i := range envs {
		line, err := records.MarshalLine(&envs[i])
		if err != nil {
			t.Fatal(err)
		}
		tampered = append(tampered, line...)
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = ledger.VerifySpoolRecords(spoolDir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Matched != 1 || len(res.Errors) == 0 || !strings.Contains(strings.Join(res.Errors, "; "), "does not match its chain digest") {
		t.Fatalf("tampered spool record was not detected: %+v", res)
	}

	// Remove the spool entirely: pending chain records must be reported missing.
	if err := os.RemoveAll(spoolDir); err != nil {
		t.Fatal(err)
	}
	res, err = ledger.VerifySpoolRecords(spoolDir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.PendingMissing != 2 || len(res.Errors) != 2 {
		t.Fatalf("missing pending spool not detected: %+v", res)
	}
	if _, err := os.Stat(spoolDir); !os.IsNotExist(err) {
		t.Fatalf("VerifySpoolRecords must not recreate spool directory: %v", err)
	}

	// Delivered records drained from the spool are not an error.
	if _, err := ledger.MarkEntriesDelivered(2); err != nil {
		t.Fatal(err)
	}
	res, err = ledger.VerifySpoolRecords(spoolDir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.DeliveredNotInSpool != 2 || res.PendingMissing != 0 {
		t.Fatalf("delivered drained records should verify: %+v", res)
	}
}

func TestVerifySpoolRecordsFailsOnTamperedLedger(t *testing.T) {
	ledger, pub, spoolDir, _ := openRecordVerifyFixture(t)
	defer ledger.Close()
	if _, err := ledger.db.Exec(`UPDATE chain_entries SET action = 'tampered' WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	res, err := ledger.VerifySpoolRecords(spoolDir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || len(res.Errors) == 0 {
		t.Fatalf("tampered ledger must fail record verification: %+v", res)
	}
}
