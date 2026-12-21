package sources

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzScanJSONLines(f *testing.F) {
	f.Add([]byte("{\"type\":\"a\"}\n{\"type\":\"b\"}\n"))
	f.Add([]byte("{\"type\":\"a\"}\nnot-json\n\n{\"type\":\"b\"}\n"))
	f.Add([]byte("[]\n1\n\"str\"\n{\"nested\":{\"a\":[1,2,3]}}\n"))
	f.Add([]byte("{\"unterminated\":\n"))
	f.Add([]byte(strings.Repeat("{\"k\":1}\n", 200)))
	f.Fuzz(func(t *testing.T, data []byte) {
		diag := NewDiagnostics()
		count := 0
		err := scanJSONLines(bytes.NewReader(data), diag, func(m map[string]any) bool {
			if m == nil {
				t.Fatal("scanner returned nil map")
			}
			count++
			return count < 100
		})
		if count > 100 {
			t.Fatalf("callback exceeded stop bound: %d", count)
		}
		if err != nil && !strings.Contains(err.Error(), "token too long") {
			// Scanner errors are surfaced as diagnostics, never panics.
			if len(diag.List()) == 0 {
				t.Fatalf("scanner error lacked diagnostic: %v", err)
			}
		}
	})
}
