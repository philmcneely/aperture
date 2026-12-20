package otlp

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/localauth"
	"github.com/aperture-security/aperture/sensor/records"
	"github.com/aperture-security/aperture/sensor/ship"
	"github.com/aperture-security/aperture/sensor/sources"
)

const TokenFileEnv = "APERTURE_OTLP_TOKEN_FILE"

// DefaultTokenFile is ~/.aperture/otlp.token.
func DefaultTokenFile(home string) string {
	return filepath.Join(home, ".aperture", "otlp.token")
}

// ResolveTokenFile applies APERTURE_OTLP_TOKEN_FILE when set.
func ResolveTokenFile(home string) string {
	if override := strings.TrimSpace(os.Getenv(TokenFileEnv)); override != "" {
		return override
	}
	return DefaultTokenFile(home)
}

// Options configures the loopback OTLP/HTTP logs collector.
type Options struct {
	TokenFile    string
	SpoolDir     string
	SpoolOptions ship.SpoolOptions
	Limits       Limits
	Now          func() time.Time
}

// Collector receives bounded OTLP/HTTP logs requests, maps supported
// GenAI/tool records to schema v2 actions, and appends redacted record
// stream segments to the private spool. Bodies are parsed in memory only and
// never persisted.
type Collector struct {
	tokenFile string
	spool     *ship.Spool
	limits    Limits
	now       func() time.Time
}

var (
	errTooLarge    = errors.New("payload too large")
	errUnsupported = errors.New("unsupported encoding")
)

func NewCollector(opts Options) (*Collector, error) {
	if strings.TrimSpace(opts.TokenFile) == "" {
		return nil, fmt.Errorf("otlp: token file path required")
	}
	if strings.TrimSpace(opts.SpoolDir) == "" {
		return nil, fmt.Errorf("otlp: spool directory required")
	}
	limits, err := normalizeLimits(opts.Limits)
	if err != nil {
		return nil, err
	}
	spool, err := ship.OpenSpool(opts.SpoolDir, opts.SpoolOptions)
	if err != nil {
		return nil, fmt.Errorf("otlp: spool: %w", err)
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Collector{tokenFile: filepath.Clean(opts.TokenFile), spool: spool, limits: limits, now: now}, nil
}

// ValidateLoopbackAddr constrains bind/listen addresses to loopback hosts.
func ValidateLoopbackAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q", addr)
	}
	if port == "" {
		return fmt.Errorf("listen port required")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("listen port must be 1..65535")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("OTLP collector must bind to a loopback address (got %q)", host)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (c *Collector) authorized(r *http.Request) (bool, int, string) {
	token, err := localauth.Read(c.tokenFile)
	if err != nil {
		return false, http.StatusServiceUnavailable, "local OTLP auth token unavailable"
	}
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return false, http.StatusUnauthorized, "bearer token required"
	}
	provided := auth[len(prefix):]
	if len(provided) != len(token) || subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
		return false, http.StatusUnauthorized, "unauthorized"
	}
	return true, 0, ""
}

func readBoundedBody(r *http.Request, limits Limits) ([]byte, error) {
	if r.ContentLength > limits.MaxCompressedBytes {
		return nil, errTooLarge
	}
	compressed, err := io.ReadAll(io.LimitReader(r.Body, limits.MaxCompressedBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(compressed)) > limits.MaxCompressedBytes {
		return nil, errTooLarge
	}
	encoding := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	switch encoding {
	case "", "identity":
		if int64(len(compressed)) > limits.MaxDecompressedBytes {
			return nil, errTooLarge
		}
		return compressed, nil
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			return nil, fmt.Errorf("invalid gzip body")
		}
		defer gz.Close()
		raw, err := io.ReadAll(io.LimitReader(gz, limits.MaxDecompressedBytes+1))
		if err != nil {
			return nil, fmt.Errorf("invalid gzip body")
		}
		if int64(len(raw)) > limits.MaxDecompressedBytes {
			return nil, errTooLarge
		}
		return raw, nil
	default:
		return nil, fmt.Errorf("%w: content-encoding %q", errUnsupported, encoding)
	}
}

func mediaKind(contentType string) (string, error) {
	if strings.TrimSpace(contentType) == "" {
		return "", fmt.Errorf("content-type required")
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", fmt.Errorf("invalid content-type")
	}
	switch strings.ToLower(mt) {
	case "application/json":
		return "json", nil
	case "application/x-protobuf", "application/protobuf":
		return "protobuf", nil
	default:
		return "", fmt.Errorf("%w: content-type %q", errUnsupported, mt)
	}
}

func (c *Collector) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	ok, status, msg := c.authorized(r)
	if !ok {
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		writeError(w, status, msg)
		return
	}
	kind, err := mediaKind(r.Header.Get("Content-Type"))
	if err != nil {
		if errors.Is(err, errUnsupported) {
			writeError(w, http.StatusUnsupportedMediaType, "unsupported content-type")
		} else {
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	raw, err := readBoundedBody(r, c.limits)
	if err != nil {
		switch {
		case errors.Is(err, errTooLarge):
			writeError(w, http.StatusRequestEntityTooLarge, "OTLP payload exceeds 4 MiB limit")
		case errors.Is(err, errUnsupported):
			writeError(w, http.StatusUnsupportedMediaType, "unsupported content-encoding")
		default:
			writeError(w, http.StatusBadRequest, "malformed OTLP payload")
		}
		return
	}
	if len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "empty OTLP payload")
		return
	}
	var logs *parsedLogs
	if kind == "json" {
		logs, err = parseJSONLogs(raw, c.limits)
	} else {
		logs, err = parseProtobufLogs(raw, c.limits)
	}
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "invalid OTLP logs payload")
		return
	}
	mapped := MapLogs(logs, MapOptions{Now: c.now})
	if len(mapped.Sessions) > 0 {
		if err := c.persistSessions(mapped.Sessions, raw); err != nil {
			writeError(w, http.StatusInsufficientStorage, "local spool unavailable; retry")
			return
		}
	}
	if kind == "protobuf" {
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		if mapped.Skipped > 0 {
			_, _ = w.Write(encodePartialSuccessProto(int64(mapped.Skipped), "unsupported log records"))
		}
		return
	}
	partial := map[string]any{}
	if mapped.Skipped > 0 {
		partial["rejectedLogRecords"] = mapped.Skipped
		partial["errorMessage"] = "unsupported log records"
	}
	writeJSON(w, http.StatusOK, map[string]any{"partialSuccess": partial})
}

func (c *Collector) persistSessions(sessions []contract.Session, raw []byte) error {
	now := c.now().UTC()
	digest := sha256.Sum256(raw)
	// Bound each batch well under the server's 500-session schema limit.
	const chunkSize = 200
	for start := 0; start < len(sessions); start += chunkSize {
		end := start + chunkSize
		if end > len(sessions) {
			end = len(sessions)
		}
		batch := &contract.IngestBatch{
			BatchID:       fmt.Sprintf("batch_otlp_%s_%d", hex.EncodeToString(digest[:8]), start),
			SchemaVersion: contract.CurrentSchemaVersion,
			Attribution:   sources.LocalAttribution("sensor"),
			PushedAt:      now.Format(time.RFC3339),
			Sessions:      sessions[start:end],
		}
		if err := contract.Validate(batch); err != nil {
			return fmt.Errorf("otlp: mapped batch invalid: %w", err)
		}
		envelopes, err := records.FromBatch(batch, nil, records.BatchOptions{ObservedAt: now})
		if err != nil {
			return err
		}
		envelopes = records.Select(envelopes, records.EmitEvents)
		if _, err := c.spool.Append(envelopes); err != nil {
			return err
		}
	}
	return nil
}

// Handler returns the loopback OTLP/HTTP logs handler.
func (c *Collector) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("/v1/logs", c.handleLogs)
	return mux
}

// Serve runs the loopback collector until ctx is cancelled.
func (c *Collector) Serve(ctx context.Context, addr string) error {
	if err := ValidateLoopbackAddr(addr); err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           c.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
