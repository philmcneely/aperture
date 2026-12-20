package push

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
	"github.com/aperture-security/aperture/sensor/state"
)

func testBatch(id string) *contract.IngestBatch {
	return &contract.IngestBatch{
		BatchID:       id,
		SchemaVersion: 1,
		Attribution: contract.Attribution{
			UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
			AgentID: "opencode:default", ToolSlug: "opencode",
		},
		PushedAt: time.Now().UTC().Format(time.RFC3339),
		Sessions: []contract.Session{},
	}
}

func TestValidateFailClosed(t *testing.T) {
	kp, _ := apcrypto.GenerateCaptureKey()
	good := Config{ServerURL: "https://example.com", Token: "t", PublicKey: kp.PublicBytes()}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Config{
		{ServerURL: "http://example.com", Token: "t", PublicKey: kp.PublicBytes()}, // non-loopback http
		{ServerURL: "https://example.com", PublicKey: kp.PublicBytes()},            // no token
		{ServerURL: "https://example.com", Token: "t"},                             // no key: fail closed
		{ServerURL: "https://example.com", Token: "t", PublicKey: []byte("short")},
	}
	for i, c := range bad {
		if err := c.Validate(); err == nil {
			t.Fatalf("case %d must fail closed", i)
		}
	}
	// Loopback http is the dev escape hatch.
	if err := (Config{ServerURL: "http://127.0.0.1:8787", Token: "t", PublicKey: kp.PublicBytes()}).Validate(); err != nil {
		t.Fatal("loopback http must be allowed:", err)
	}
}

func TestFlushLosslessRetry(t *testing.T) {
	kp, _ := apcrypto.GenerateCaptureKey()
	var received [][]byte
	fail := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if fail {
			w.WriteHeader(500)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		received = append(received, body)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	client, err := NewClient(Config{ServerURL: srv.URL, Token: "tok", PublicKey: kp.PublicBytes()})
	if err != nil {
		t.Fatal(err)
	}
	st, _ := state.Open(t.TempDir())
	defer st.Close()

	// First flush: server down → batch stays staged, nothing acked.
	acked, err := client.Flush(st, testBatch("b1"), 100)
	if err != nil || len(acked) != 0 {
		t.Fatalf("failed push must not ack: %v %v", acked, err)
	}
	pending, _ := st.Pending(10)
	if len(pending) != 1 {
		t.Fatal("batch must remain in outbox after failure")
	}

	// Second flush: server up → the SAME staged batch ships (no re-scan).
	fail = false
	acked, err = client.Flush(st, testBatch("b2"), 200)
	if err != nil || len(acked) != 2 {
		t.Fatalf("retry must ack both: %v %v", acked, err)
	}
	pending, _ = st.Pending(10)
	if len(pending) != 0 {
		t.Fatal("outbox must drain after acks")
	}
	// Payloads are sealed: server can open them with the private seed.
	for _, blob := range received {
		plain, err := apcrypto.Open(kp.Decapsulation, blob)
		if err != nil {
			t.Fatal("payload must be a valid seal:", err)
		}
		var b contract.IngestBatch
		if err := json.Unmarshal(plain, &b); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSendBatchSealsAndSendsDirectly(t *testing.T) {
	kp, _ := apcrypto.GenerateCaptureKey()
	var gotBatchID, gotSeal, gotAuth string
	var gotBatch contract.IngestBatch
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBatchID = r.Header.Get("X-Aperture-Batch-Id")
		gotSeal = r.Header.Get("X-Aperture-Seal")
		gotAuth = r.Header.Get("Authorization")
		if fail {
			w.WriteHeader(500)
			return
		}
		plain, err := apcrypto.Open(kp.Decapsulation, body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		if err := json.Unmarshal(plain, &gotBatch); err != nil {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	client, err := NewClient(Config{ServerURL: srv.URL, Token: "tok", PublicKey: kp.PublicBytes()})
	if err != nil {
		t.Fatal(err)
	}
	batch := testBatch("b_send_batch")
	if err := client.SendBatch(batch); err != nil {
		t.Fatal(err)
	}
	if gotBatchID != "b_send_batch" || gotSeal != "APR1/mlkem1024-aes256gcm" || gotAuth != "Bearer tok" {
		t.Fatalf("sealed request metadata wrong: id=%q seal=%q auth=%q", gotBatchID, gotSeal, gotAuth)
	}
	if gotBatch.BatchID != "b_send_batch" || gotBatch.SchemaVersion != 1 {
		t.Fatalf("sealed batch payload wrong: %+v", gotBatch)
	}
	fail = true
	if err := client.SendBatch(batch); err == nil {
		t.Fatal("server failure must return error")
	}
}

func TestDecodePublicKey(t *testing.T) {
	kp, _ := apcrypto.GenerateCaptureKey()
	b64 := base64.StdEncoding.EncodeToString(kp.PublicBytes())
	got, err := DecodePublicKey(b64)
	if err != nil || len(got) != 1568 {
		t.Fatal("round trip failed")
	}
}
