package chain

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	CollectorURLEnv             = "APERTURE_COLLECTOR_URL"
	CollectorWriteTokenFileEnv  = "APERTURE_COLLECTOR_WRITE_TOKEN_FILE"
	CollectorPublicKeyFileEnv   = "APERTURE_COLLECTOR_PUBLIC_KEY_FILE"
	CollectorAllowPlaintextEnv  = "APERTURE_COLLECTOR_ALLOW_PLAINTEXT"
	DefaultCollectorTimeout     = 15 * time.Second
	DefaultCollectorBatchRows   = 200
	DefaultCollectorBatchBytes  = 4 * 1024 * 1024
	DefaultCollectorMaxAttempts = 3
	DefaultCollectorBackoff     = 500 * time.Millisecond
	DefaultCollectorMaxBackoff  = 30 * time.Second
	maxCollectorResponseBytes   = 1024 * 1024
)

// CollectorClientConfig is the validated sensor→collector direct-shipping config.
type CollectorClientConfig struct {
	URL                string
	WriteToken         string
	CollectorPublicKey []byte
	/** Pinned collector receipt key set (old + new during rotation). */
	CollectorPublicKeys [][]byte
	Timeout             time.Duration
	BatchRows           int
	BatchBytes          int
	MaxAttempts         int
	BaseBackoff         time.Duration
	MaxBackoff          time.Duration
}

// ResolveCollectorWriteTokenPath returns the configured token file or the
// private state-dir default. Token values are never accepted from arguments.
func ResolveCollectorWriteTokenPath(stateDir string) string {
	if p := strings.TrimSpace(os.Getenv(CollectorWriteTokenFileEnv)); p != "" {
		return p
	}
	return filepath.Join(stateDir, "collector-write.token")
}

// ResolveCollectorPublicKeyPath returns the pinned collector receipt-key file.
func ResolveCollectorPublicKeyPath(stateDir string) string {
	if p := strings.TrimSpace(os.Getenv(CollectorPublicKeyFileEnv)); p != "" {
		return p
	}
	return filepath.Join(stateDir, "collector.pub")
}

func readTokenFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("collector write token file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("collector write token file must be a regular non-symlink file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("collector write token file permissions must be 0600 (or stricter)")
	}
	if info.Size() > 4096 {
		return "", fmt.Errorf("collector write token file is too large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read collector write token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", fmt.Errorf("collector write token file must contain a single non-whitespace token")
	}
	return token, nil
}

func validateCollectorURL(raw string, allowPlaintext bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("collector URL invalid")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("collector URL must use https")
	}
	if u.User != nil {
		return "", fmt.Errorf("collector URL must not contain credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("collector URL must not contain query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if u.Scheme == "http" && !loopback && !allowPlaintext {
		return "", fmt.Errorf("plaintext non-loopback collector URL refused; use https or set %s=1 for controlled development", CollectorAllowPlaintextEnv)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// LoadCollectorClientConfig resolves env/file collector configuration. Secrets
// are read from files only (never process args) and errors never include values.
func LoadCollectorClientConfig(stateDir string) (*CollectorClientConfig, error) {
	rawURL := strings.TrimSpace(os.Getenv(CollectorURLEnv))
	if rawURL == "" {
		return nil, fmt.Errorf("%s is required", CollectorURLEnv)
	}
	allowPlaintext := strings.TrimSpace(os.Getenv(CollectorAllowPlaintextEnv)) == "1"
	base, err := validateCollectorURL(rawURL, allowPlaintext)
	if err != nil {
		return nil, err
	}
	tokenPath := ResolveCollectorWriteTokenPath(stateDir)
	token, err := readTokenFile(tokenPath)
	if err != nil {
		return nil, err
	}
	pubPath := ResolveCollectorPublicKeyPath(stateDir)
	pubs, err := LoadPublicKeysFile(pubPath)
	if err != nil {
		return nil, fmt.Errorf("collector public key: %w", err)
	}
	for _, pub := range pubs {
		if len(pub) != 1952 {
			return nil, fmt.Errorf("collector public key must be a 1952-byte ML-DSA-65 key")
		}
	}
	return &CollectorClientConfig{
		URL: base, WriteToken: token, CollectorPublicKey: pubs[0], CollectorPublicKeys: pubs,
		Timeout: DefaultCollectorTimeout, BatchRows: DefaultCollectorBatchRows,
		BatchBytes: DefaultCollectorBatchBytes, MaxAttempts: DefaultCollectorMaxAttempts,
		BaseBackoff: DefaultCollectorBackoff, MaxBackoff: DefaultCollectorMaxBackoff,
	}, nil
}

// CollectorClient posts signed batches/checkpoints and verifies signed receipts.
type CollectorClient struct {
	cfg  CollectorClientConfig
	http *http.Client
}

// NewCollectorClient validates config and constructs the HTTP client.
func NewCollectorClient(cfg CollectorClientConfig) (*CollectorClient, error) {
	keys := make([][]byte, 0, len(cfg.CollectorPublicKeys)+1)
	seen := map[string]bool{}
	addKey := func(key []byte) error {
		if len(key) != 1952 {
			return fmt.Errorf("collector public key must be a 1952-byte ML-DSA-65 key")
		}
		fp := KeyFingerprint(key)
		if seen[fp] {
			return nil
		}
		seen[fp] = true
		keys = append(keys, key)
		return nil
	}
	if len(cfg.CollectorPublicKey) > 0 {
		if err := addKey(cfg.CollectorPublicKey); err != nil {
			return nil, err
		}
	}
	for _, key := range cfg.CollectorPublicKeys {
		if err := addKey(key); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(cfg.URL) == "" || cfg.WriteToken == "" || len(keys) == 0 {
		return nil, fmt.Errorf("chain: collector URL, write token, and collector public key are required")
	}
	cfg.CollectorPublicKey = keys[0]
	cfg.CollectorPublicKeys = keys
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultCollectorTimeout
	}
	if cfg.BatchRows <= 0 || cfg.BatchRows > 2000 {
		cfg.BatchRows = DefaultCollectorBatchRows
	}
	if cfg.BatchBytes <= 0 || cfg.BatchBytes > 8*1024*1024 {
		cfg.BatchBytes = DefaultCollectorBatchBytes
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = DefaultCollectorMaxAttempts
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = DefaultCollectorBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = DefaultCollectorMaxBackoff
	}
	client := &http.Client{
		Timeout: cfg.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return fmt.Errorf("collector redirect refused")
		},
	}
	return &CollectorClient{cfg: cfg, http: client}, nil
}

type collectorHTTPError struct {
	status int
	msg    string
}

func (e *collectorHTTPError) Error() string {
	return fmt.Sprintf("collector rejected delivery (%d): %s", e.status, e.msg)
}

func (e *collectorHTTPError) retryable() bool {
	return e.status == 408 || e.status == 429 || e.status >= 500
}

type collectorResponse struct {
	Receipt   json.RawMessage `json:"receipt"`
	Duplicate bool            `json:"duplicate"`
	Error     string          `json:"error"`
}

func (c *CollectorClient) post(ctx context.Context, path string, payload any) (*CollectorReceipt, bool, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, false, err
	}
	if len(body) > 8*1024*1024 {
		return nil, false, fmt.Errorf("chain: collector request exceeds 8 MiB")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL+path, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.WriteToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("collector request failed")
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, maxCollectorResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, false, fmt.Errorf("collector response read failed")
	}
	if len(raw) > maxCollectorResponseBytes {
		return nil, false, fmt.Errorf("collector response exceeds size limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := ""
		var er collectorResponse
		if json.Unmarshal(raw, &er) == nil {
			msg = sanitizeError(er.Error)
		}
		return nil, false, &collectorHTTPError{status: resp.StatusCode, msg: msg}
	}
	var parsed collectorResponse
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Receipt) == 0 {
		return nil, false, fmt.Errorf("collector returned malformed JSON")
	}
	var receipt CollectorReceipt
	if err := json.Unmarshal(parsed.Receipt, &receipt); err != nil {
		return nil, false, fmt.Errorf("collector receipt malformed")
	}
	if err := VerifyCollectorReceiptWithKeys(c.cfg.CollectorPublicKeys, &receipt); err != nil {
		return nil, false, fmt.Errorf("collector receipt invalid: %w", err)
	}
	return &receipt, parsed.Duplicate, nil
}

func (c *CollectorClient) postEntries(ctx context.Context, chainID string, batch *AuditBatch) (*CollectorReceipt, bool, error) {
	receipt, duplicate, err := c.post(ctx, "/v1/chains/"+url.PathEscape(chainID)+"/entries", batch)
	if err != nil {
		return nil, false, err
	}
	if receipt.Kind != "entries" || receipt.ChainID != chainID || receipt.FirstSeq == nil ||
		receipt.LastSeq == nil || *receipt.FirstSeq != batch.FirstSeq ||
		*receipt.LastSeq != batch.LastSeq || receipt.HeadHash != batch.LastEntryHash ||
		receipt.CheckpointID != nil || receipt.RowCount < batch.RowCount {
		return nil, false, fmt.Errorf("collector receipt does not match submitted batch")
	}
	return receipt, duplicate, nil
}

func (c *CollectorClient) postCheckpoint(ctx context.Context, chainID string, cp *CheckpointArtifact) (*CollectorReceipt, bool, error) {
	receipt, duplicate, err := c.post(ctx, "/v1/chains/"+url.PathEscape(chainID)+"/checkpoints", cp)
	if err != nil {
		return nil, false, err
	}
	if receipt.Kind != "checkpoint" || receipt.ChainID != chainID || receipt.CheckpointID == nil ||
		*receipt.CheckpointID != cp.CheckpointID || receipt.HeadHash != cp.HeadHash ||
		receipt.RowCount != cp.RowCount || receipt.FirstSeq != nil || receipt.LastSeq != nil {
		return nil, false, fmt.Errorf("collector receipt does not match submitted checkpoint")
	}
	return receipt, duplicate, nil
}

// ShipOptions controls retry/backoff behavior; zero values use defaults.
type ShipOptions struct {
	IgnoreBackoff bool
	MaxAttempts   int
	Now           func() time.Time
	Sleep         func(context.Context, time.Duration) error
	RandIntn      func(int64) int64
}

// ShipResult summarizes one direct-ship invocation.
type ShipResult struct {
	EntriesDelivered     int  `json:"entriesDelivered"`
	BatchesAcked         int  `json:"batchesAcked"`
	CheckpointsDelivered int  `json:"checkpointsDelivered"`
	CheckpointCreated    bool `json:"checkpointCreated,omitempty"`
	PendingEntries       int  `json:"pendingEntries"`
	PendingCheckpoints   int  `json:"pendingCheckpoints"`
	Deferred             bool `json:"deferred,omitempty"`
}

func defaultShipSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func chainJitter(n int64) int64 {
	if n <= 1 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return int64(binary.BigEndian.Uint64(b[:]) % uint64(n))
}

func chainBackoff(attempt int, base, max time.Duration, randIntn func(int64) int64) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := base
	for i := 1; i < attempt; i++ {
		if d >= max/2 {
			d = max
			break
		}
		d *= 2
	}
	if d > max {
		d = max
	}
	if d <= 0 {
		return 0
	}
	if randIntn == nil {
		randIntn = chainJitter
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	j := randIntn(int64(half) + 1)
	if j < 0 {
		j = 0
	}
	if j > int64(half) {
		j = int64(half)
	}
	return half + time.Duration(j)
}

func (c *CollectorClient) retry(ctx context.Context, opts ShipOptions, fn func() error) error {
	attempts := opts.MaxAttempts
	if attempts <= 0 {
		attempts = c.cfg.MaxAttempts
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = defaultShipSleep
	}
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		lastErr = fn()
		if lastErr == nil {
			return nil
		}
		if herr, ok := lastErr.(*collectorHTTPError); ok && !herr.retryable() {
			return lastErr
		}
		if attempt == attempts {
			break
		}
		if err := sleep(ctx, chainBackoff(attempt, c.cfg.BaseBackoff, c.cfg.MaxBackoff, opts.RandIntn)); err != nil {
			return err
		}
	}
	return lastErr
}

// Ship drains pending chain entries/checkpoints directly to the collector.
// Delivery flags advance only after a verified collector receipt is stored
// (collector acceptance is idempotent, so crashes replay safely).
func Ship(ctx context.Context, l *Ledger, key *Key, client *CollectorClient, opts ShipOptions) (ShipResult, error) {
	var res ShipResult
	if l == nil || key == nil || client == nil {
		return res, fmt.Errorf("chain ship: ledger, key, and client are required")
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	meta, err := l.Meta()
	if err != nil {
		return res, err
	}
	if meta.SignerFingerprint != key.Fingerprint || !strings.HasPrefix(meta.ChainID, "sensor-"+key.Fingerprint+"-") {
		return res, fmt.Errorf("chain ship: signing key does not match ledger chain")
	}
	if !opts.IgnoreBackoff && meta.ShipNextAttemptMS > 0 && opts.Now().UnixMilli() < meta.ShipNextAttemptMS {
		res.Deferred = true
		if st, err := l.Status(); err == nil {
			res.PendingEntries = st.PendingEntries
			res.PendingCheckpoints = st.PendingCheckpoints
		}
		return res, nil
	}

	cp, created, err := l.EnsureCheckpoint(key, opts.Now())
	if err != nil {
		return res, err
	}
	if created && cp != nil {
		res.CheckpointCreated = true
	} else {
		_ = cp
	}

	fail := func(shipErr error) (ShipResult, error) {
		msg := sanitizeError(shipErr.Error())
		failures := meta.ShipFailures + 1
		attempt := failures
		if attempt < 1 {
			attempt = 1
		}
		delay := chainBackoff(attempt, client.cfg.BaseBackoff, client.cfg.MaxBackoff, opts.RandIntn)
		now := opts.Now()
		_ = l.SetShipFailure(failures, msg, now.Add(delay).UnixMilli(), now.UnixMilli())
		if st, stErr := l.Status(); stErr == nil {
			res.PendingEntries = st.PendingEntries
			res.PendingCheckpoints = st.PendingCheckpoints
		}
		return res, shipErr
	}

	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		pending, err := l.PendingEntries(client.cfg.BatchRows, client.cfg.BatchBytes)
		if err != nil {
			return res, err
		}
		if len(pending) == 0 {
			break
		}
		if err := verifyEntriesShape(pending, meta.ChainID); err != nil {
			return fail(fmt.Errorf("chain ship: local entries invalid: %w", err))
		}
		batch, err := BuildAuditBatch(key, meta.ChainID, pending)
		if err != nil {
			return fail(err)
		}
		if err := client.retry(ctx, opts, func() error {
			_, _, err := client.postEntries(ctx, meta.ChainID, batch)
			return err
		}); err != nil {
			return fail(fmt.Errorf("chain ship entries %d-%d: %w", batch.FirstSeq, batch.LastSeq, err))
		}
		if _, err := l.MarkEntriesDelivered(batch.LastSeq); err != nil {
			return res, err
		}
		res.EntriesDelivered += len(pending)
		res.BatchesAcked++
	}

	checkpoints, err := l.PendingCheckpoints(100)
	if err != nil {
		return res, err
	}
	for i := range checkpoints {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		cp := checkpoints[i].Checkpoint
		if err := client.retry(ctx, opts, func() error {
			_, _, err := client.postCheckpoint(ctx, meta.ChainID, &cp)
			return err
		}); err != nil {
			return fail(fmt.Errorf("chain ship checkpoint %d: %w", cp.CheckpointSeq, err))
		}
		if err := l.MarkCheckpointDelivered(cp.CheckpointID); err != nil {
			return res, err
		}
		res.CheckpointsDelivered++
	}
	nowMS := opts.Now().UnixMilli()
	if err := l.ClearShipFailure(nowMS); err != nil {
		return res, err
	}
	if st, err := l.Status(); err == nil {
		res.PendingEntries = st.PendingEntries
		res.PendingCheckpoints = st.PendingCheckpoints
	}
	return res, nil
}

// ShipLoop periodically drains the sensor chain to the collector until ctx ends.
func ShipLoop(ctx context.Context, l *Ledger, key *Key, client *CollectorClient, interval time.Duration, onResult func(ShipResult), onErr func(error)) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	run := func() {
		res, err := Ship(ctx, l, key, client, ShipOptions{})
		if err != nil {
			if onErr != nil {
				onErr(err)
			}
			return
		}
		if onResult != nil && (res.EntriesDelivered > 0 || res.CheckpointsDelivered > 0 || res.CheckpointCreated) {
			onResult(res)
		}
	}
	run()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

// DecodePublicKeyB64 is a small helper for collector public key files/env tests.
func DecodePublicKeyB64(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != 1952 {
		return nil, fmt.Errorf("public key must be base64 of a 1952-byte ML-DSA-65 key")
	}
	return raw, nil
}
