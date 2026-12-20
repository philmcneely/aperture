// Package osassistant reads OS-assistant / Apple Intelligence USAGE
// METADATA from macOS knowledgeC.db (plan H) — the one surface no
// adapter or billing connector will ever cover.
//
// Privacy contract (same hard limits as browseruse, enforced by tests):
//   - bundle-id + usage-event count + first/last use DAY only
//   - fixed allowlist of assistant-related bundle ids; all other app
//     usage is ignored entirely (not even aggregated)
//   - never titles, content, queries, or structured metadata
//   - read-only, best-effort; TCC Full Disk Access gated — an
//     unreadable store is skipped, never an error
//
// macOS only. knowledgeC.db is Core Data: ZOBJECT rows with
// ZSTREAMNAME='/app/usage', ZVALUESTRING=bundle id, ZSTARTDATE in
// Core Data epoch (seconds since 2001-01-01 UTC).
package osassistant

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sqlitesafe"
)

// assistantBundles is the fixed allowlist — Siri, Apple Intelligence,
// and the system assistant surfaces. Deliberately narrow: generic app
// usage is NOT this scanner's job.
var assistantBundles = []string{
	"com.apple.Siri",
	"com.apple.siri",
	"com.apple.assistant",
	"com.apple.assistantd",
	"com.apple.AssistantServices",
	"com.apple.siri.inference",
	"com.apple.intelligenceplatform",
	"com.apple.IntelligencePlatform",
	"com.apple.generativeexperiences",
	"com.apple.WritingTools",
	"com.apple.ImagePlayground",
	"com.apple.suggestions",
}

func bundleAllowed(bundle string) bool {
	l := strings.ToLower(bundle)
	for _, b := range assistantBundles {
		if l == strings.ToLower(b) || strings.HasPrefix(l, strings.ToLower(b)+".") {
			return true
		}
	}
	return false
}

// coreDataEpoch: 2001-01-01 UTC in Unix seconds.
const coreDataEpoch = 978307200

// Scan returns assistant-usage observations, or nil off macOS / when
// the store is unreadable (TCC) / when no allowlisted usage exists.
func Scan() []contract.AssistantUseObservation {
	if runtime.GOOS != "darwin" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	path := filepath.Join(home, "Library", "Application Support", "Knowledge", "knowledgeC.db")
	if obs := scanStore(path); obs != nil {
		return []contract.AssistantUseObservation{*obs}
	}
	return nil
}

func scanStore(path string) *contract.AssistantUseObservation {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	db, cleanup, err := sqlitesafe.Open(path, sqlitesafe.Options{BusyTimeoutMS: 1500, MaxSnapshotBytes: 128 * 1024 * 1024})
	if err != nil {
		return nil
	}
	defer cleanup()
	rows, err := db.Query(`SELECT ZVALUESTRING, ZSTARTDATE FROM ZOBJECT
		WHERE ZSTREAMNAME = '/app/usage' AND ZVALUESTRING IS NOT NULL LIMIT 50000`)
	if err != nil {
		return nil // schema drift or TCC denial: skip silently
	}
	defer rows.Close()

	type agg struct {
		count             int
		firstDay, lastDay string
	}
	byBundle := map[string]*agg{}
	for rows.Next() {
		var bundle string
		var start sql.NullFloat64
		if rows.Scan(&bundle, &start) != nil || !start.Valid {
			continue
		}
		if !bundleAllowed(bundle) {
			continue
		}
		ts := time.Unix(int64(start.Float64)+coreDataEpoch, 0).UTC()
		if ts.Year() < 2001 || ts.Year() > 2100 {
			continue
		}
		day := ts.Format("2006-01-02")
		a := byBundle[bundle]
		if a == nil {
			a = &agg{firstDay: day, lastDay: day}
			byBundle[bundle] = a
		}
		a.count++
		if day < a.firstDay {
			a.firstDay = day
		}
		if day > a.lastDay {
			a.lastDay = day
		}
	}
	if len(byBundle) == 0 {
		return nil
	}
	obs := &contract.AssistantUseObservation{Source: path}
	for bundle, a := range byBundle {
		obs.Bundles = append(obs.Bundles, contract.AssistantBundleUse{
			BundleID: bundle, Uses: a.count, FirstDay: a.firstDay, LastDay: a.lastDay,
		})
	}
	return obs
}
