// Package push implements the lossless collector→server push contract:
// batches are ML-KEM sealed at the application layer (mandatory, §6.2),
// staged in the outbox, and cursors advance ONLY after the server acks.
package push

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
	"github.com/aperture-security/aperture/sensor/state"
)

// Config is the remote push configuration.
type Config struct {
	ServerURL string // https required for non-loopback
	Token     string // per-sensor bearer
	PublicKey []byte // server ML-KEM-1024 ingest key (1568 bytes)
}

// Validate enforces the transport + sealing invariants.
func (c Config) Validate() error {
	u, err := url.Parse(c.ServerURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("push: invalid server URL")
	}
	loopback := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"
	if u.Scheme != "https" && !loopback {
		return fmt.Errorf("push: non-loopback server URL must use https")
	}
	if c.Token == "" {
		return fmt.Errorf("push: token required")
	}
	if len(c.PublicKey) != 1568 {
		return fmt.Errorf("push: server ingest public key required (ML-KEM-1024, 1568 bytes) — fail closed, no plaintext push")
	}
	return nil
}

// Client pushes batches to a central server.
type Client struct {
	cfg  Config
	ek   *mlkem.EncapsulationKey1024
	http *http.Client
}

// NewClient validates config and parses the ingest key.
func NewClient(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	ek, err := apcrypto.ParsePublicKey(cfg.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Client{
		cfg:  cfg,
		ek:   ek,
		http: &http.Client{Timeout: 60 * time.Second},
	}, nil
}

// SealBatch serializes + seals a batch (exported for dry-run inspection).
func (c *Client) SealBatch(batch *contract.IngestBatch) ([]byte, error) {
	if err := contract.Validate(batch); err != nil {
		return nil, fmt.Errorf("push: batch invalid: %w", err)
	}
	plain, err := json.Marshal(batch)
	if err != nil {
		return nil, err
	}
	return apcrypto.Seal(c.ek, plain)
}

// Send ships one sealed batch; returns nil only on server ack (2xx).
func (c *Client) Send(batchID string, sealed []byte) error {
	req, err := http.NewRequest(http.MethodPost,
		strings.TrimRight(c.cfg.ServerURL, "/")+"/api/v1/ingest/batch",
		bytes.NewReader(sealed))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Aperture-Batch-Id", batchID)
	req.Header.Set("X-Aperture-Seal", "APR1/mlkem1024-aes256gcm")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("push: server %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// SendBatch seals and sends one batch directly, returning nil only on
// server ack. It does not touch the state outbox; callers own durable
// checkpointing (for example, the local spool shipper).
func (c *Client) SendBatch(batch *contract.IngestBatch) error {
	if batch == nil {
		return fmt.Errorf("push: batch required")
	}
	sealed, err := c.SealBatch(batch)
	if err != nil {
		return err
	}
	return c.Send(batch.BatchID, sealed)
}

// Flush stages the batch in the outbox, then attempts delivery of all
// pending batches. Cursors are the CALLER's responsibility and must only
// advance after Flush reports the batch acked.
func (c *Client) Flush(st *state.DB, batch *contract.IngestBatch, nowMS int64) (acked []string, err error) {
	sealed, err := c.SealBatch(batch)
	if err != nil {
		return nil, err
	}
	if err := st.Enqueue(batch.BatchID, sealed, nowMS); err != nil {
		return nil, err
	}
	pending, err := st.Pending(20)
	if err != nil {
		return nil, err
	}
	for _, it := range pending {
		if err := c.Send(it.BatchID, it.Payload); err != nil {
			_ = st.MarkAttempt(it.BatchID)
			continue // lossless: stays in the outbox for the next push
		}
		if err := st.Ack(it.BatchID); err != nil {
			return acked, err
		}
		acked = append(acked, it.BatchID)
	}
	return acked, nil
}

// DecodePublicKey parses a base64 ML-KEM-1024 public key from config.
func DecodePublicKey(b64 string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
}
