package enforce

import (
	"errors"
	"strings"
	"testing"
)

func TestRecordRecorderRunsOutsideQueueLockAndNeverChangesDecision(t *testing.T) {
	e := NewEngine(nil)
	var got []DecisionRecord
	var gotErr error
	e.SetRecordRecorder(func(rec DecisionRecord) error {
		got = append(got, rec)
		return errors.New("simulated local disk failure")
	})
	e.SetRecordErrorHandler(func(err error) { gotErr = err })
	d := e.Evaluate(req("read"))
	if d.Decision != "allow" {
		t.Fatalf("recorder error must not change decision: %+v", d)
	}
	if len(got) != 1 || got[0].Decision != "allow" || got[0].ToolName != "Bash" {
		t.Fatalf("recorder got wrong record: %+v", got)
	}
	if gotErr == nil || !strings.Contains(gotErr.Error(), "simulated local disk failure") {
		t.Fatalf("recorder error was not surfaced: %v", gotErr)
	}
	if drained := e.DrainRecords(); len(drained) != 1 {
		t.Fatalf("server-report queue lost record: %+v", drained)
	}
}
