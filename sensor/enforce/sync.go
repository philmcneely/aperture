// Policy sync: the decision endpoint fetches the authoritative policy
// bundle (class rules + host rules + revocations + global halt) from the
// server on a short cadence. Revocation stops the NEXT call; a fetch
// failure leaves the cache to expire into fail-closed holds, never
// silent allowance.
//
// When a policy public key is configured (embedded default or env
// override), every bundle MUST carry a valid ML-DSA-65 signature over
// its canonical bytes. Unsigned/forged bundles are refused — a stolen
// bearer token alone can no longer push `mode: off`.
package enforce

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/crypto"
)

// PolicyBundle is the server's /api/v1/enforce/policy response.
type PolicyBundle struct {
	Mode                string            `json:"mode"`
	ClassDecisions      map[string]string `json:"classDecisions"`
	HostDecisions       map[string]string `json:"hostDecisions,omitempty"`
	TrifectaEscalate    bool              `json:"trifectaEscalation"`
	RevokedAgents       []string          `json:"revokedAgents"`
	GlobalHalt          bool              `json:"globalHalt"`
	Grants              []Grant           `json:"grants"`
	Capabilities        []Capability      `json:"capabilities,omitempty"`
	RevokedCapabilities []string          `json:"revokedCapabilities,omitempty"`
	TTLSeconds          int               `json:"ttlSeconds"`
	IssuedAt            string            `json:"issuedAt,omitempty"`
	// Signature is base64 ML-DSA-65 over CanonicalBundleBytes.
	Signature string `json:"signature,omitempty"`
}

// maxBundleAge bounds replay: a signed bundle older than its TTL plus
// this grace window is refused even if the signature verifies.
const maxBundleAgeGrace = 5 * time.Minute

// verifyBundle checks the ML-DSA-65 signature over the canonical bytes.
// Fail-closed: any problem means the bundle MUST NOT be applied.
func verifyBundle(b *PolicyBundle, policyPub []byte) error {
	if b.Signature == "" {
		return fmt.Errorf("policy bundle unsigned — refusing (policy key configured)")
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil {
		return fmt.Errorf("policy signature: bad base64: %w", err)
	}
	msg, err := CanonicalBundleBytes(b)
	if err != nil {
		return fmt.Errorf("policy canonical: %w", err)
	}
	if err := crypto.VerifySign(crypto.MLDSA65, policyPub, msg, sig); err != nil {
		return fmt.Errorf("policy signature INVALID — refusing bundle: %w", err)
	}
	// Replay bound: issuedAt must be recent (TTL + grace). A missing
	// issuedAt on a signed bundle is a format violation — refuse.
	if b.IssuedAt == "" {
		return fmt.Errorf("policy bundle: signed but no issuedAt — refusing")
	}
	issued, err := time.Parse(time.RFC3339, b.IssuedAt)
	if err != nil {
		return fmt.Errorf("policy bundle: bad issuedAt: %w", err)
	}
	ttl := time.Duration(b.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	age := time.Since(issued)
	if age > ttl+maxBundleAgeGrace {
		return fmt.Errorf("policy bundle stale (issued %s) — possible replay, refusing", b.IssuedAt)
	}
	if age < -maxBundleAgeGrace {
		return fmt.Errorf("policy bundle issued in the future — refusing")
	}
	return nil
}

// FetchPolicy pulls the bundle and applies it to the engine. When
// policyPub is non-nil, signatures are mandatory (fail-closed).
func FetchPolicy(e *Engine, serverURL, token, machineID string, policyPub ...[]byte) error {
	url := strings.TrimRight(serverURL, "/") + "/api/v1/enforce/policy"
	if machineID != "" {
		url += "?machine=" + machineID
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("policy fetch: server %d", resp.StatusCode)
	}
	var b PolicyBundle
	if err := json.Unmarshal(body, &b); err != nil {
		return fmt.Errorf("policy fetch: bad bundle: %w", err)
	}
	if len(b.ClassDecisions) == 0 {
		return fmt.Errorf("policy fetch: empty class rules — refusing to apply")
	}
	var appliedPub []byte
	for _, pub := range policyPub {
		if len(pub) > 0 {
			if err := verifyBundle(&b, pub); err != nil {
				return err
			}
			appliedPub = pub
			break // first configured key is authoritative
		}
	}
	ttl := time.Duration(b.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	e.Update(&Policy{
		Mode:                b.Mode,
		ClassDecisions:      b.ClassDecisions,
		HostDecisions:       b.HostDecisions,
		TrifectaEscalate:    b.TrifectaEscalate,
		RevokedAgents:       b.RevokedAgents,
		GlobalHalt:          b.GlobalHalt,
		Grants:              b.Grants,
		Capabilities:        b.Capabilities,
		RevokedCapabilities: b.RevokedCapabilities,
		TTL:                 ttl,
		PolicyPub:           appliedPub,
	})
	return nil
}

// SyncLoop fetches policy on the bundle's cadence until stop is closed.
// Fetch failures are logged by the caller's callback; the stale cache
// fails closed on its own.
func SyncLoop(e *Engine, serverURL, token, machineID string, stop <-chan struct{}, onErr func(error), policyPub ...[]byte) {
	interval := 30 * time.Second
	for {
		if err := FetchPolicy(e, serverURL, token, machineID, policyPub...); err != nil && onErr != nil {
			onErr(err)
		}
		select {
		case <-stop:
			return
		case <-time.After(interval):
		}
	}
}

// ReportLoop drains evaluated decisions to the server so live holds
// become STEP_UP approval requests (plan E5). Best-effort: a failed
// report re-queues nothing (bounded loss acceptable — the sensor's
// local decision stands regardless; the server's hold is advisory
// workflow, not the enforcement point).
func ReportLoop(e *Engine, serverURL, token, machineID string, stop <-chan struct{}, onErr func(error)) {
	interval := 15 * time.Second
	url := strings.TrimRight(serverURL, "/") + "/api/v1/enforce/decisions"
	client := &http.Client{Timeout: 15 * time.Second}
	for {
		select {
		case <-stop:
			return
		case <-time.After(interval):
		}
		recs := e.DrainRecords()
		if len(recs) == 0 {
			continue
		}
		body, err := json.Marshal(map[string]any{"machineId": machineID, "decisions": recs})
		if err != nil {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(body)))
		if err != nil {
			continue
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			if onErr != nil {
				onErr(err)
			}
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if onErr != nil {
				onErr(fmt.Errorf("decision report: server %d", resp.StatusCode))
			}
		}
	}
}
