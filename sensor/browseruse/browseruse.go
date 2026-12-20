// Package browseruse reads AI-web-chat USAGE METADATA from browser
// history stores — the biggest casual-usage blind spot (plan G).
//
// Privacy contract (hard limits, enforced by tests):
//   - domain + visit count + first/last visit DATE only
//   - never full URLs, paths, query strings, titles, or page content
//   - only a fixed allowlist of AI chat domains is counted; all other
//     history is ignored entirely (not even aggregated)
//   - read-only, best-effort; locked/unreadable stores are skipped
//
// Sources: Chromium History SQLite (Chrome/Edge/Brave/Arc), Firefox
// places.sqlite, Safari History.db (macOS, Full Disk Access gated).
package browseruse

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

// aiChatDomains is the fixed allowlist — the ONLY domains counted.
var aiChatDomains = []string{
	"chatgpt.com", "chat.openai.com",
	"claude.ai",
	"gemini.google.com", "bard.google.com",
	"copilot.microsoft.com",
	"chat.mistral.ai",
	"chat.deepseek.com",
	"grok.com",
	"perplexity.ai",
	"poe.com",
	"huggingface.co",
	"meta.ai",
}

// domainMatch: exact or subdomain of an allowlisted apex.
func domainMatch(host, apex string) bool {
	host = strings.ToLower(host)
	return host == apex || strings.HasSuffix(host, "."+apex)
}

// Scan returns per-browser AI-chat usage observations for this machine.
func Scan() []contract.BrowserUseObservation {
	var out []contract.BrowserUseObservation
	for _, store := range historyStores() {
		if obs := scanStore(store.browser, store.path); obs != nil {
			out = append(out, *obs)
		}
	}
	return out
}

type store struct {
	browser string
	path    string
}

// historyStores enumerates known browser history DB locations per OS.
func historyStores() []store {
	home, _ := os.UserHomeDir()
	var stores []store
	switch runtime.GOOS {
	case "darwin":
		chrome := filepath.Join(home, "Library", "Application Support")
		stores = append(stores,
			store{"chrome", filepath.Join(chrome, "Google", "Chrome", "Default", "History")},
			store{"edge", filepath.Join(chrome, "Microsoft Edge", "Default", "History")},
			store{"brave", filepath.Join(chrome, "BraveSoftware", "Brave-Browser", "Default", "History")},
			store{"arc", filepath.Join(chrome, "Arc", "User Data", "Default", "History")},
			store{"safari", filepath.Join(home, "Library", "Safari", "History.db")},
			store{"firefox", filepath.Join(home, "Library", "Application Support", "Firefox", "Profiles")},
		)
	case "windows":
		local := os.Getenv("LOCALAPPDATA")
		roaming := os.Getenv("APPDATA")
		if local == "" {
			local = filepath.Join(home, "AppData", "Local")
		}
		if roaming == "" {
			roaming = filepath.Join(home, "AppData", "Roaming")
		}
		stores = append(stores,
			store{"chrome", filepath.Join(local, "Google", "Chrome", "User Data", "Default", "History")},
			store{"edge", filepath.Join(local, "Microsoft", "Edge", "User Data", "Default", "History")},
			store{"brave", filepath.Join(local, "BraveSoftware", "Brave-Browser", "User Data", "Default", "History")},
			store{"firefox", filepath.Join(roaming, "Mozilla", "Firefox", "Profiles")},
		)
	default:
		cfg := filepath.Join(home, ".config")
		stores = append(stores,
			store{"chrome", filepath.Join(cfg, "google-chrome", "Default", "History")},
			store{"chromium", filepath.Join(cfg, "chromium", "Default", "History")},
			store{"edge", filepath.Join(cfg, "microsoft-edge", "Default", "History")},
			store{"brave", filepath.Join(cfg, "BraveSoftware", "Brave-Browser", "Default", "History")},
			store{"firefox", filepath.Join(home, ".mozilla", "firefox")},
		)
	}
	// Firefox profiles: expand <profile-dir>/*.default*/places.sqlite.
	var expanded []store
	for _, s := range stores {
		if s.browser != "firefox" {
			expanded = append(expanded, s)
			continue
		}
		entries, err := os.ReadDir(s.path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() && (strings.Contains(e.Name(), ".default") || strings.HasSuffix(e.Name(), ".default-release")) {
				expanded = append(expanded, store{"firefox", filepath.Join(s.path, e.Name(), "places.sqlite")})
			}
		}
	}
	return expanded
}

// scanStore reads one history DB read-only. Chromium/Firefox/Safari
// schemas differ; each query extracts ONLY url-host + visit timestamps
// for allowlisted domains, aggregated in Go (never ships raw rows).
func scanStore(browser, path string) *contract.BrowserUseObservation {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	db, cleanup, err := sqlitesafe.Open(path, sqlitesafe.Options{BusyTimeoutMS: 1500, MaxSnapshotBytes: 128 * 1024 * 1024})
	if err != nil {
		return nil
	}
	defer cleanup()

	type visit struct {
		host string
		ts   time.Time
	}
	var visits []visit
	collect := func(query string, parse func(*sql.Rows) (string, time.Time, bool)) {
		rows, err := db.Query(query)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() && len(visits) < 50_000 {
			if host, ts, ok := parse(rows); ok {
				visits = append(visits, visit{host, ts})
			}
		}
	}

	switch browser {
	case "safari":
		// Safari: Core Data timestamps (seconds since 2001-01-01).
		collect(`SELECT i.url, v.visit_time FROM history_visits v
			JOIN history_items i ON v.history_item = i.id LIMIT 50000`,
			func(r *sql.Rows) (string, time.Time, bool) {
				var u string
				var t float64
				if r.Scan(&u, &t) != nil {
					return "", time.Time{}, false
				}
				return hostOf(u), time.Unix(int64(t)+978307200, 0), true
			})
	case "firefox":
		// Firefox: microseconds since epoch.
		collect(`SELECT p.url, h.visit_date FROM moz_historyvisits h
			JOIN moz_places p ON h.place_id = p.id LIMIT 50000`,
			func(r *sql.Rows) (string, time.Time, bool) {
				var u string
				var t int64
				if r.Scan(&u, &t) != nil {
					return "", time.Time{}, false
				}
				return hostOf(u), time.UnixMicro(t), true
			})
	default:
		// Chromium: microseconds since 1601-01-01.
		collect(`SELECT u.url, v.visit_time FROM visits v
			JOIN urls u ON v.url = u.id LIMIT 50000`,
			func(r *sql.Rows) (string, time.Time, bool) {
				var u string
				var t int64
				if r.Scan(&u, &t) != nil {
					return "", time.Time{}, false
				}
				return hostOf(u), time.UnixMicro(t - 11644473600_000000), true
			})
	}

	// Aggregate: allowlisted domains only, day precision.
	type agg struct {
		count             int
		firstDay, lastDay string
	}
	byDomain := map[string]*agg{}
	for _, v := range visits {
		matched := ""
		for _, apex := range aiChatDomains {
			if domainMatch(v.host, apex) {
				matched = apex
				break
			}
		}
		if matched == "" || v.ts.IsZero() || v.ts.Year() < 2000 {
			continue
		}
		day := v.ts.UTC().Format("2006-01-02")
		a := byDomain[matched]
		if a == nil {
			a = &agg{firstDay: day, lastDay: day}
			byDomain[matched] = a
		}
		a.count++
		if day < a.firstDay {
			a.firstDay = day
		}
		if day > a.lastDay {
			a.lastDay = day
		}
	}
	if len(byDomain) == 0 {
		return nil
	}
	obs := &contract.BrowserUseObservation{Browser: browser, Source: path}
	for domain, a := range byDomain {
		obs.Domains = append(obs.Domains, contract.BrowserDomainUse{
			Domain: domain, Visits: a.count, FirstDay: a.firstDay, LastDay: a.lastDay,
		})
	}
	return obs
}

// hostOf extracts the hostname from a URL without parsing paths/query
// into any retained structure.
func hostOf(rawURL string) string {
	s := rawURL
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	} else {
		return ""
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	return strings.ToLower(s)
}
