package collector

import "testing"

func TestScheduledCommandIsSync(t *testing.T) {
	if ScheduledCommand != "sync" {
		t.Fatalf("scheduled command = %q, want sync", ScheduledCommand)
	}
	if xmlEscape("a&b<c>\"") != "a&amp;b&lt;c&gt;&quot;" {
		t.Fatal("xml escaping regression")
	}
}
