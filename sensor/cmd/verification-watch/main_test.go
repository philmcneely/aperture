package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunBaselineAndProbeFailure(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-now", "2026-12-30"}, &stdout, &stderr); code != 0 {
		t.Fatalf("baseline watch failed (code %d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "status: OK") {
		t.Fatalf("expected OK status, got %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-now", "2026-12-30", "-probe-failure", "unix-path-probe-linux"}, &stdout, &stderr); code != 1 {
		t.Fatalf("probe failure should exit 1, got %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "PROBE unix-path-probe-linux: status=failure") {
		t.Fatalf("expected probe failure line, got %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-now", "2026-12-30", "-json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("json baseline watch failed (code %d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"ok": true`) {
		t.Fatalf("expected JSON ok report, got %s", stdout.String())
	}
}
