package browseruse

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// makeChromiumHistory builds a History DB with AI + non-AI visits.
func makeChromiumHistory(t *testing.T, path string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Exec(`CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)`)
	db.Exec(`CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)`)
	// Chromium epoch: microseconds since 1601-01-01.
	epoch := int64(11644473600_000000)
	now := time.Now().UnixMicro() + epoch
	urls := []struct {
		id  int
		url string
	}{
		{1, "https://chatgpt.com/c/secret-conversation-id?prompt=private"},
		{2, "https://claude.ai/chat/abc"},
		{3, "https://evil.example.com/chatgpt.com"}, // NOT an AI domain
		{4, "https://bank.example.com/account?ssn=123"},
		{5, "https://sub.chatgpt.com/x"},
	}
	for _, u := range urls {
		db.Exec(`INSERT INTO urls VALUES (?, ?, 'PRIVATE TITLE')`, u.id, u.url)
		db.Exec(`INSERT INTO visits VALUES (?, ?, ?)`, u.id, u.id, now)
	}
}

func TestScanStoreChromiumMetadataOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "History")
	makeChromiumHistory(t, path)
	obs := scanStore("chrome", path)
	if obs == nil {
		t.Fatal("expected observations")
	}
	byDomain := map[string]int{}
	for _, d := range obs.Domains {
		byDomain[d.Domain] = d.Visits
		if d.FirstDay == "" || d.LastDay == "" {
			t.Fatal("days required")
		}
	}
	if byDomain["chatgpt.com"] != 2 { // apex + subdomain
		t.Fatalf("chatgpt visits: %v", byDomain)
	}
	if byDomain["claude.ai"] != 1 {
		t.Fatalf("claude visits: %v", byDomain)
	}
	// Non-AI domains must be entirely absent.
	if _, ok := byDomain["bank.example.com"]; ok {
		t.Fatal("non-AI domain must never be counted")
	}
	if _, ok := byDomain["evil.example.com"]; ok {
		t.Fatal("lookalike path must not match")
	}
	// PRIVACY: serialized observation must contain no URLs, paths,
	// titles, or query content.
	raw, _ := json.Marshal(obs)
	for _, forbidden := range []string{"secret-conversation-id", "prompt=private", "PRIVATE TITLE", "/chat/abc", "ssn=123", "https://"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("privacy violation: %q in observation", forbidden)
		}
	}
}

func TestScanStoreNoAIUsageReturnsNil(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "History")
	os.MkdirAll(dir, 0o755)
	db, _ := sql.Open("sqlite", path)
	db.Exec(`CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)`)
	db.Exec(`CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)`)
	db.Exec(`INSERT INTO urls VALUES (1, 'https://news.example.com', 'x')`)
	db.Exec(`INSERT INTO visits VALUES (1, 1, 13300000000000000)`)
	db.Close()
	if obs := scanStore("chrome", path); obs != nil {
		t.Fatalf("no AI usage must produce no observation: %+v", obs)
	}
}

func TestScanStoreMissingFileSkipped(t *testing.T) {
	if obs := scanStore("chrome", filepath.Join(t.TempDir(), "nope")); obs != nil {
		t.Fatal("missing store must be skipped")
	}
}

func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"https://ChatGPT.com/c/abc?x=1": "chatgpt.com",
		"http://user@claude.ai:8080/x":  "claude.ai",
		"not-a-url":                     "",
		"https://sub.gemini.google.com": "sub.gemini.google.com",
	}
	for in, want := range cases {
		if got := hostOf(in); got != want {
			t.Fatalf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDomainMatch(t *testing.T) {
	if !domainMatch("chatgpt.com", "chatgpt.com") || !domainMatch("a.chatgpt.com", "chatgpt.com") {
		t.Fatal("apex + subdomain must match")
	}
	if domainMatch("notchatgpt.com", "chatgpt.com") || domainMatch("chatgpt.com.evil.io", "chatgpt.com") {
		t.Fatal("lookalikes must not match")
	}
}
