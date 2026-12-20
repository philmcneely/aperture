package state

import (
	"testing"
)

func TestCursorAdvanceOnlyForward(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ms, _ := st.Cursor("opencode")
	if ms != 0 {
		t.Fatal("new source must start at 0")
	}
	if err := st.AdvanceCursor("opencode", 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.AdvanceCursor("opencode", 500); err != nil {
		t.Fatal(err)
	}
	ms, _ = st.Cursor("opencode")
	if ms != 1000 {
		t.Fatalf("cursor must never move backward: %d", ms)
	}
}

func TestSpoolProgressDurableAndForwardOnly(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	offset, attempts, next, err := st.SpoolProgress("segment-a")
	if err != nil || offset != 0 || attempts != 0 || next != 0 {
		t.Fatalf("fresh spool progress wrong: %d %d %d %v", offset, attempts, next, err)
	}
	if err := st.SpoolAdvance("segment-a", 120, 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.SpoolFail("segment-a", 2, 5000, 4000); err != nil {
		t.Fatal(err)
	}
	offset, attempts, next, err = st.SpoolProgress("segment-a")
	if err != nil || offset != 120 || attempts != 2 || next != 5000 {
		t.Fatalf("failed spool progress wrong: %d %d %d %v", offset, attempts, next, err)
	}
	// ACK offset never moves backward and clears retry state.
	if err := st.SpoolAdvance("segment-a", 50, 6000); err != nil {
		t.Fatal(err)
	}
	offset, attempts, next, err = st.SpoolProgress("segment-a")
	if err != nil || offset != 120 || attempts != 0 || next != 0 {
		t.Fatalf("advanced spool progress wrong: %d %d %d %v", offset, attempts, next, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	offset, _, _, err = st.SpoolProgress("segment-a")
	if err != nil || offset != 120 {
		t.Fatalf("spool progress not durable: %d %v", offset, err)
	}
	if err := st.SpoolReset("segment-a"); err != nil {
		t.Fatal(err)
	}
	offset, attempts, next, err = st.SpoolProgress("segment-a")
	if err != nil || offset != 0 || attempts != 0 || next != 0 {
		t.Fatalf("reset spool progress wrong: %d %d %d %v", offset, attempts, next, err)
	}
}

func TestRuleCatalogStateDurable(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	gen, digest, err := st.RuleCatalogState()
	if err != nil || gen != 0 || digest != "" {
		t.Fatalf("fresh rule state wrong: %d %q %v", gen, digest, err)
	}
	if err := st.SetRuleCatalogState(3, "abc123", 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	gen, digest, err = st.RuleCatalogState()
	if err != nil || gen != 3 || digest != "abc123" {
		t.Fatalf("rule state not durable: %d %q %v", gen, digest, err)
	}
	if err := st.SetRuleCatalogState(4, "def456", 2000); err != nil {
		t.Fatal(err)
	}
	gen, digest, _ = st.RuleCatalogState()
	if gen != 4 || digest != "def456" {
		t.Fatalf("rule state update wrong: %d %q", gen, digest)
	}
}

func TestOutboxAckLifecycle(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.Enqueue("b1", []byte("sealed-1"), 100); err != nil {
		t.Fatal(err)
	}
	if err := st.Enqueue("b2", []byte("sealed-2"), 200); err != nil {
		t.Fatal(err)
	}
	// Idempotent enqueue (replay must not duplicate).
	if err := st.Enqueue("b1", []byte("sealed-1"), 100); err != nil {
		t.Fatal(err)
	}
	pending, err := st.Pending(10)
	if err != nil || len(pending) != 2 {
		t.Fatalf("expected 2 pending, got %d (%v)", len(pending), err)
	}
	if pending[0].BatchID != "b1" {
		t.Fatal("oldest-first ordering")
	}
	if err := st.MarkAttempt("b1"); err != nil {
		t.Fatal(err)
	}
	if err := st.Ack("b1"); err != nil {
		t.Fatal(err)
	}
	pending, _ = st.Pending(10)
	if len(pending) != 1 || pending[0].BatchID != "b2" {
		t.Fatal("ack must remove exactly the acked batch")
	}
}
