package main

import (
	"strings"
	"testing"
)

func TestCollectCommandValidation(t *testing.T) {
	t.Setenv("APERTURE_STATE_DIR", t.TempDir())
	if err := cmdCollect([]string{"--bind", "0.0.0.0"}); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("non-loopback bind must fail closed: %v", err)
	}
	if err := cmdCollect([]string{"--port", "0"}); err == nil {
		t.Fatal("port 0 must fail")
	}
	if err := cmdCollect([]string{"--port", "4318", "--bind", "192.168.1.2"}); err == nil {
		t.Fatal("LAN bind must fail")
	}
}
