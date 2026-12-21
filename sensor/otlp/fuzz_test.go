package otlp

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"testing"
)

func fuzzGzip(data []byte) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(data)
	_ = gz.Close()
	return buf.Bytes()
}

func FuzzOTLPParseLogs(f *testing.F) {
	f.Add([]byte(`{"resourceLogs":[]}`), "json")
	f.Add([]byte(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"attributes":[{"key":"aperture.actor.id","value":{"stringValue":"actor-1"}}]}]}]}]}`), "json")
	f.Add([]byte(`{"resourceLogs":[`), "json")
	f.Add([]byte(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"secret"},"attributes":[{"key":"aperture.actor.id","value":{"arrayValue":{"values":[{"stringValue":"x"}]}}}]}]}]}]}`), "json")
	f.Add([]byte{0x0a, 0x00}, "protobuf")
	f.Add([]byte("not-protobuf"), "protobuf")
	f.Fuzz(func(t *testing.T, data []byte, kind string) {
		limits := DefaultLimits()
		var logs *parsedLogs
		var err error
		if kind == "protobuf" {
			logs, err = parseProtobufLogs(data, limits)
		} else {
			logs, err = parseJSONLogs(data, limits)
		}
		if err != nil {
			return
		}
		if logs == nil {
			t.Fatal("parser returned nil logs without error")
		}
		if len(logs.ResourceLogs) > limits.MaxResourceLogs {
			t.Fatalf("resourceLogs exceeded bound: %d", len(logs.ResourceLogs))
		}
		total := 0
		for _, rl := range logs.ResourceLogs {
			if len(rl.ScopeLogs) > limits.MaxScopeLogs {
				t.Fatalf("scopeLogs exceeded bound: %d", len(rl.ScopeLogs))
			}
			for _, sl := range rl.ScopeLogs {
				total += len(sl.Logs)
				if len(sl.Logs) > limits.MaxLogRecordsPerScope {
					t.Fatalf("logRecords exceeded scope bound: %d", len(sl.Logs))
				}
			}
		}
		if total > limits.MaxTotalLogRecords {
			t.Fatalf("total log records exceeded bound: %d", total)
		}
		_ = MapLogs(logs, MapOptions{})
	})
}

func FuzzOTLPBoundedBody(f *testing.F) {
	plain := []byte(`{"resourceLogs":[]}`)
	f.Add(plain, "")
	f.Add(fuzzGzip(plain), "gzip")
	f.Add([]byte("not-gzip"), "gzip")
	f.Add([]byte("plain"), "br")
	f.Add([]byte{}, "")
	f.Fuzz(func(t *testing.T, data []byte, encoding string) {
		limits := DefaultLimits()
		limits.MaxCompressedBytes = 64 * 1024
		limits.MaxDecompressedBytes = 64 * 1024
		req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1/v1/logs", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		switch encoding {
		case "gzip", "x-gzip", "br":
			req.Header.Set("Content-Encoding", encoding)
		}
		raw, err := readBoundedBody(req, limits)
		if err == nil && int64(len(raw)) > limits.MaxDecompressedBytes {
			t.Fatalf("decompressed body exceeded limit: %d", len(raw))
		}
	})
}
