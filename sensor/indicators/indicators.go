// Package indicators derives normalized, defanged observables (domains, URLs,
// public IPs, emails, hashes) from action events with privacy filtering and
// bounded pivot samples.
package indicators

import (
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
)

const (
	TypeDomain = "domain"
	TypeURL    = "url"
	TypeIPv4   = "ipv4"
	TypeIPv6   = "ipv6"
	TypeEmail  = "email"
	TypeHash   = "hash"

	DefaultMaxIndicators = 500
	DefaultMaxPivots     = 5
)

// Value is one normalized/defanged indicator occurrence.
type Value struct {
	Type  string
	Value string
}

// Pivot identifies a sample event/session/agent/machine that observed an
// indicator. Pivots are bounded samples, not exhaustive references.
type Pivot struct {
	EventID    string `json:"eventId,omitempty"`
	SessionID  string `json:"sessionId,omitempty"`
	AgentID    string `json:"agentId,omitempty"`
	SubAgentID string `json:"subAgentId,omitempty"`
	ToolSlug   string `json:"toolSlug,omitempty"`
	MachineID  string `json:"machineId,omitempty"`
}

// Indicator is a deduplicated observable with occurrence count and sample
// pivots. Values are normalized/defanged; URL userinfo/query/fragment are
// stripped and loopback/RFC1918/private noise is suppressed.
type Indicator struct {
	Type      string  `json:"type"`
	Value     string  `json:"value"`
	Count     int     `json:"count"`
	FirstSeen string  `json:"firstSeen"`
	LastSeen  string  `json:"lastSeen"`
	Pivots    []Pivot `json:"pivots"`
}

// Options bounds per-run cardinality and sample pivot count.
type Options struct {
	MaxIndicators int
	MaxPivots     int
}

var (
	urlRe    = regexp.MustCompile("(?i)https?://[^\\s<>\"'`]+")
	emailRe  = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+\b`)
	hashRe   = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{128}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b`)
	ipv4Re   = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	ipv6Re   = regexp.MustCompile(`(?i)\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b`)
	domainRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)

	ignoredTLDs = map[string]bool{
		"json": true, "jsonl": true, "txt": true, "md": true, "ts": true, "tsx": true,
		"js": true, "jsx": true, "py": true, "go": true, "yaml": true, "yml": true,
		"toml": true, "sh": true, "log": true, "db": true, "sqlite": true, "png": true,
		"jpg": true, "jpeg": true, "svg": true, "html": true, "css": true, "lock": true,
		"zip": true, "tar": true, "gz": true, "pdf": true, "map": true,
	}
	suppressedDomains = []string{".local", ".localhost", ".internal", ".home.arpa", ".lan", ".corp"}
)

func isPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	// Shared address space (RFC 6598) and limited broadcast are not useful
	// external indicators.
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if addr.Is4() && (cgnat.Contains(addr) || addr == netip.MustParseAddr("255.255.255.255")) {
		return false
	}
	return addr.IsGlobalUnicast()
}

func normalizeDomain(raw string) (string, bool) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 || strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
		return "", false
	}
	for _, suffix := range suppressedDomains {
		if strings.HasSuffix(d, suffix) {
			return "", false
		}
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", false
			}
			if (i == 0 || i == len(label)-1) && c == '-' {
				return "", false
			}
		}
	}
	tld := labels[len(labels)-1]
	if ignoredTLDs[tld] {
		return "", false
	}
	alpha := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			alpha = false
			break
		}
	}
	if !alpha && !strings.HasPrefix(tld, "xn--") {
		return "", false
	}
	return d, true
}

func defangDomain(d string) string { return strings.ReplaceAll(d, ".", "[.]") }

func defangIPv4(ip string) string { return strings.ReplaceAll(ip, ".", "[.]") }

func trimURLPunct(raw string) string {
	raw = strings.TrimSpace(raw)
	for len(raw) > 0 {
		switch raw[len(raw)-1] {
		case '.', ',', ';', ':', '!', '?', ')', '}':
			raw = raw[:len(raw)-1]
		default:
			return raw
		}
	}
	return raw
}

func sanitizeURL(raw string) (Value, []Value, bool) {
	raw = trimURLPunct(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return Value{}, nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Value{}, nil, false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return Value{}, nil, false
	}
	var hostVal Value
	var urlHost string
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !isPublicAddr(addr) {
			return Value{}, nil, false
		}
		addr = addr.Unmap()
		if addr.Is4() {
			hostVal = Value{Type: TypeIPv4, Value: defangIPv4(addr.String())}
			urlHost = hostVal.Value
		} else {
			hostVal = Value{Type: TypeIPv6, Value: addr.String()}
			urlHost = "[" + hostVal.Value + "]"
		}
	} else {
		domain, ok := normalizeDomain(host)
		if !ok {
			return Value{}, nil, false
		}
		hostVal = Value{Type: TypeDomain, Value: defangDomain(domain)}
		urlHost = hostVal.Value
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	portPart := ""
	if port != "" {
		if !isNumericPort(port) {
			return Value{}, nil, false
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return Value{}, nil, false
		}
		portPart = ":" + port
	}
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	path = redact.Cap(redact.Text(path), 512)
	defangedScheme := "hxxp"
	if scheme == "https" {
		defangedScheme = "hxxps"
	}
	value := defangedScheme + "://" + urlHost + portPart + path
	value = redact.Cap(value, 1024)
	return Value{Type: TypeURL, Value: value}, []Value{hostVal}, true
}

func isNumericPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ExtractText scans one bounded text fragment and returns deduplicated
// normalized/defanged indicators in deterministic extraction order.
func ExtractText(text string) []Value {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var out []Value
	seen := map[string]bool{}
	add := func(v Value) {
		if v.Type == "" || v.Value == "" {
			return
		}
		key := v.Type + "|" + v.Value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, v)
	}
	for _, match := range urlRe.FindAllString(text, -1) {
		if uval, hosts, ok := sanitizeURL(match); ok {
			add(uval)
			for _, h := range hosts {
				add(h)
			}
		}
	}
	// URLs are handled above and removed from the text before scanning for
	// emails/hashes/IPs/domains so userinfo or query secrets cannot leak as
	// separate indicators.
	cleaned := urlRe.ReplaceAllString(text, " ")
	for _, match := range emailRe.FindAllString(cleaned, -1) {
		lower := strings.ToLower(strings.TrimSpace(match))
		local, domainPart, ok := strings.Cut(lower, "@")
		if !ok || local == "" || len(local) > 64 {
			continue
		}
		domain, ok := normalizeDomain(domainPart)
		if !ok {
			continue
		}
		add(Value{Type: TypeEmail, Value: redact.Cap(redact.Text(local), 64) + "[@]" + defangDomain(domain)})
	}
	for _, match := range hashRe.FindAllString(cleaned, -1) {
		add(Value{Type: TypeHash, Value: strings.ToLower(match)})
	}
	for _, match := range ipv4Re.FindAllString(cleaned, -1) {
		addr, err := netip.ParseAddr(match)
		if err != nil || !addr.Is4() || !isPublicAddr(addr) {
			continue
		}
		add(Value{Type: TypeIPv4, Value: defangIPv4(addr.Unmap().String())})
	}
	for _, match := range ipv6Re.FindAllString(cleaned, -1) {
		if !strings.Contains(match, ":") {
			continue
		}
		addr, err := netip.ParseAddr(match)
		if err != nil || !addr.Is6() {
			continue
		}
		if !isPublicAddr(addr) {
			continue
		}
		add(Value{Type: TypeIPv6, Value: addr.Unmap().String()})
	}
	for _, match := range domainRe.FindAllString(cleaned, -1) {
		domain, ok := normalizeDomain(match)
		if !ok {
			continue
		}
		add(Value{Type: TypeDomain, Value: defangDomain(domain)})
	}
	return out
}

// ExtractAction extracts deduplicated indicators from one action event.
func ExtractAction(a *contract.ActionEvent) []Value {
	if a == nil {
		return nil
	}
	var out []Value
	seen := map[string]bool{}
	add := func(v Value) {
		key := v.Type + "|" + v.Value
		if v.Type == "" || v.Value == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, v)
	}
	for _, text := range []string{a.Input, a.TargetHost, a.TargetPath} {
		for _, v := range ExtractText(text) {
			add(v)
		}
	}
	if a.DiffSHA256 != "" {
		for _, v := range ExtractText(a.DiffSHA256) {
			if v.Type == TypeHash {
				add(v)
			}
		}
	}
	return out
}

type agg struct {
	ind      Indicator
	first    time.Time
	last     time.Time
	pivSeen  map[string]bool
	hasFirst bool
	hasLast  bool
}

// Extract derives deduplicated indicators with counts, first/last timestamps,
// and bounded sample pivots from a validated batch. Cardinality and pivot
// samples are capped per call.
func Extract(batch *contract.IngestBatch, opts Options) []Indicator {
	if batch == nil {
		return nil
	}
	if opts.MaxIndicators <= 0 {
		opts.MaxIndicators = DefaultMaxIndicators
	}
	if opts.MaxPivots <= 0 {
		opts.MaxPivots = DefaultMaxPivots
	}
	aggs := map[string]*agg{}
	for _, session := range batch.Sessions {
		for i := range session.Actions {
			action := &session.Actions[i]
			values := ExtractAction(action)
			if len(values) == 0 {
				continue
			}
			ts, tsErr := time.Parse(time.RFC3339Nano, action.TS)
			pivot := Pivot{
				EventID: action.EventID, SessionID: session.SessionID,
				AgentID: session.Attribution.AgentID, SubAgentID: action.SubAgentID,
				ToolSlug: session.Attribution.ToolSlug, MachineID: session.Attribution.MachineID,
			}
			for _, v := range values {
				key := v.Type + "|" + v.Value
				a, ok := aggs[key]
				if !ok {
					if len(aggs) >= opts.MaxIndicators {
						continue
					}
					a = &agg{
						ind:     Indicator{Type: v.Type, Value: v.Value, Pivots: []Pivot{}},
						pivSeen: map[string]bool{},
					}
					aggs[key] = a
				}
				a.ind.Count++
				if tsErr == nil {
					if !a.hasFirst || ts.Before(a.first) {
						a.first = ts
						a.ind.FirstSeen = ts.UTC().Format(time.RFC3339Nano)
						a.hasFirst = true
					}
					if !a.hasLast || ts.After(a.last) {
						a.last = ts
						a.ind.LastSeen = ts.UTC().Format(time.RFC3339Nano)
						a.hasLast = true
					}
				}
				pkey := pivot.EventID + "|" + pivot.SessionID
				if !a.pivSeen[pkey] && len(a.ind.Pivots) < opts.MaxPivots {
					a.pivSeen[pkey] = true
					a.ind.Pivots = append(a.ind.Pivots, pivot)
				}
			}
		}
	}
	out := make([]Indicator, 0, len(aggs))
	for _, a := range aggs {
		if a.ind.FirstSeen == "" {
			a.ind.FirstSeen = "1970-01-01T00:00:00Z"
		}
		if a.ind.LastSeen == "" {
			a.ind.LastSeen = a.ind.FirstSeen
		}
		out = append(out, a.ind)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// IsPublicIPString exposes the public-IP predicate for tests/parity.
func IsPublicIPString(s string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return false
	}
	return isPublicAddr(addr)
}
