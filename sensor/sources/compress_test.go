package sources

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func writeZstd(t *testing.T, path string, data []byte) {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	if err := os.WriteFile(path, enc.EncodeAll(data, nil), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadFileBoundedZstdAndLimits(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "doc.json")
	if err := os.WriteFile(plain, []byte(`{"hello":"world"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadFileBounded(plain, 1024); err != nil || string(got) != `{"hello":"world"}` {
		t.Fatalf("plain read: %q %v", got, err)
	}
	if _, err := ReadFileBounded(plain, 4); err == nil {
		t.Fatal("oversized plain file must be rejected")
	}
	compressed := filepath.Join(dir, "doc.json.zst")
	writeZstd(t, compressed, []byte(`{"hello":"compressed"}`))
	if got, err := ReadFileBounded(compressed, 1024); err != nil || string(got) != `{"hello":"compressed"}` {
		t.Fatalf("zstd read: %q %v", got, err)
	}
	compressedZstd := filepath.Join(dir, "doc.json.zstd")
	writeZstd(t, compressedZstd, []byte(`{"hello":"compressed-zstd"}`))
	if got, err := ReadFileBounded(compressedZstd, 1024); err != nil || string(got) != `{"hello":"compressed-zstd"}` {
		t.Fatalf("zstd suffix read: %q %v", got, err)
	}
	if _, err := ReadFileBounded(compressed, 4); err == nil {
		t.Fatal("oversized decompressed file must be rejected")
	}
	link := filepath.Join(dir, "link.json.zst")
	if err := os.Symlink(compressed, link); err != nil {
		t.Skip("symlink unavailable:", err)
	}
	if _, err := ReadFileBounded(link, 1024); err == nil {
		t.Fatal("symlink artifact must be rejected")
	}
	corrupt := filepath.Join(dir, "corrupt.json.zst")
	if err := os.WriteFile(corrupt, []byte("not zstd"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileBounded(corrupt, 1024); err == nil {
		t.Fatal("corrupt zstd artifact must fail")
	}
}

func TestWalkJSONLIncludesZstdAndEachLineDecompresses(t *testing.T) {
	dir := t.TempDir()
	lines := []byte("{\"type\":\"a\"}\nnot-json\n{\"type\":\"b\"}\n")
	zpath := filepath.Join(dir, "session.jsonl.zst")
	writeZstd(t, zpath, lines)
	if err := os.WriteFile(filepath.Join(dir, "plain.json"), []byte(`{"x":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	writeZstd(t, filepath.Join(dir, "other.json.zst"), []byte(`{"x":2}`))
	found := WalkJSONL(dir, false, 100)
	if len(found) != 1 || found[0] != zpath {
		t.Fatalf("WalkJSONL(false) = %v", found)
	}
	foundJSON := WalkJSONL(dir, true, 100)
	if len(foundJSON) != 3 {
		t.Fatalf("WalkJSONL(true) expected 3 artifacts, got %v", foundJSON)
	}
	d := NewDiagnostics()
	var types []string
	if err := EachLineWithDiagnostics(zpath, d, func(m map[string]any) bool {
		types = append(types, Str(m, "type"))
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if len(types) != 2 || types[0] != "a" || types[1] != "b" {
		t.Fatalf("decompressed JSONL types = %v", types)
	}
	diags := d.List()
	if len(diags) != 1 || diags[0].Kind != "malformed-jsonl-line" || diags[0].Count != 1 {
		t.Fatalf("diagnostics = %+v", diags)
	}
	// Oversized decompressed stream is rejected with a bounded diagnostic.
	big := filepath.Join(dir, "big.jsonl.zst")
	writeZstd(t, big, bytes.Repeat([]byte(`{"x":"y"}`+"\n"), 3_500_000))
	d2 := NewDiagnostics()
	if err := EachLineWithDiagnostics(big, d2, func(map[string]any) bool { return true }); err == nil {
		t.Fatal("oversized decompressed stream must fail")
	}
	if got := d2.List(); len(got) == 0 || got[0].Kind != "zstd-decode-failed" {
		t.Fatalf("oversized diagnostics = %+v", got)
	}
}
