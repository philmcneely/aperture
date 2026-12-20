// Package sources defines the sensor's source-adapter contract and the
// shared normalization helpers (ids, attribution, action classification).
//
// Adapters are read-only and best-effort: a parse failure on one file is
// skipped with a warning, never fatal to a scan. Everything an adapter
// emits passes through on-device redaction before it can enter a batch.
package sources

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/aperture-security/aperture/sensor/contract"
)

// Adapter is one on-device data source.
type Adapter interface {
	Slug() string
	// Discover reports whether this source has data on this machine.
	Discover() bool
	// Scan emits normalized sessions. sinceMillis bounds the scan
	// (0 = full); cursors let adapters skip already-shipped data.
	Scan(opts ScanOpts) ([]contract.Session, error)
}

// ScanOpts controls one adapter scan.
type ScanOpts struct {
	SinceMillis int64
	Attribution contract.Attribution
	// Diagnostics, when non-nil, collects bounded content-free parser
	// diagnostics for checkin coverage telemetry.
	Diagnostics *Diagnostics
}

// SessionID derives the stable dedup id: sess_<sha256(tool|external)[:32]>.
func SessionID(toolSlug, externalID string) string {
	sum := sha256.Sum256([]byte(toolSlug + "|" + externalID))
	return "sess_" + hex.EncodeToString(sum[:16])
}

// EventID derives evt_<sha256(session|turn|seq)[:32]>.
func EventID(sessionID, turnID string, seq int) string {
	sum := sha256.Sum256([]byte(sessionID + "|" + turnID + "|" + itoa(seq)))
	return "evt_" + hex.EncodeToString(sum[:16])
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// MachineID returns a stable per-machine identifier derived from the
// hostname + OS user (no hardware serials; privacy-preserving).
func MachineID() string {
	host, _ := os.Hostname()
	u, _ := user.Current()
	name := ""
	if u != nil {
		name = u.Username
	}
	sum := sha256.Sum256([]byte(host + "|" + name))
	return "m_" + hex.EncodeToString(sum[:8])
}

// LocalAttribution builds the attribution stamped on every session.
// userEmail resolution order: APERTURE_USER_EMAIL → git config → OS user.
func LocalAttribution(toolSlug string) contract.Attribution {
	host, _ := os.Hostname()
	email := os.Getenv("APERTURE_USER_EMAIL")
	if email == "" {
		email = gitEmail()
	}
	if email == "" {
		u, _ := user.Current()
		if u != nil {
			email = u.Username + "@local"
		} else {
			email = "unknown@local"
		}
	}
	return contract.Attribution{
		UserEmail: email,
		MachineID: MachineID(),
		Hostname:  host,
		AgentID:   toolSlug + ":default",
		ToolSlug:  toolSlug,
	}
}

func gitEmail() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(home, ".gitconfig"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "email") {
			if _, v, ok := strings.Cut(line, "="); ok {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}
