package indicators

import (
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/contract"
)

func TestExtractTextNormalizesDefangsAndStripsSecrets(t *testing.T) {
	sha := strings.Repeat("A", 64)
	text := "curl https://alice:hunter2@Evil.Example.COM:443/path/secret?token=SUPERSECRET#frag " +
		"mail Alice@Example.COM host 8.8.8.8 v6 2001:4860:4860::8888 hash " + sha +
		" loop http://127.0.0.1/admin private http://10.0.0.5/x http://192.168.1.4 http://172.16.0.9 " +
		"local http://printer.local/x"
	values := ExtractText(text)
	got := map[string]int{}
	for _, v := range values {
		got[v.Type+"|"+v.Value]++
	}
	for _, want := range []string{
		TypeURL + "|hxxps://evil[.]example[.]com/path/secret",
		TypeDomain + "|evil[.]example[.]com",
		TypeDomain + "|example[.]com",
		TypeEmail + "|alice[@]example[.]com",
		TypeIPv4 + "|8[.]8[.]8[.]8",
		TypeIPv6 + "|2001:4860:4860::8888",
		TypeHash + "|" + strings.ToLower(sha),
	} {
		if got[want] != 1 {
			t.Fatalf("missing/duplicated indicator %q in %+v (all=%+v)", want, got, values)
		}
	}
	if len(values) != 7 {
		t.Fatalf("expected 7 deduped indicators, got %d: %+v", len(values), values)
	}
	joined := ""
	for _, v := range values {
		joined += v.Type + "|" + v.Value + "\n"
		if strings.Contains(v.Value, "hunter2") || strings.Contains(v.Value, "SUPERSECRET") ||
			strings.Contains(v.Value, "token=") || strings.Contains(v.Value, "127.0.0.1") ||
			strings.Contains(v.Value, "10.0.0.5") || strings.Contains(v.Value, "192.168.1.4") ||
			strings.Contains(v.Value, "172.16.0.9") || strings.Contains(v.Value, "local") {
			t.Fatalf("privacy/noise violation in indicator: %+v", v)
		}
	}
	if strings.Contains(joined, "10.0.0.5") || strings.Contains(joined, "127.0.0.1") {
		t.Fatalf("private/loopback noise leaked: %s", joined)
	}
}

func TestExtractActionAndAggregatePivotsCaps(t *testing.T) {
	attr := contract.Attribution{
		UserEmail: "u@example.com", MachineID: "m_indicator", Hostname: "host",
		AgentID: "claude-code:default", ToolSlug: "claude-code",
	}
	hash := strings.Repeat("b", 40)
	batch := &contract.IngestBatch{
		BatchID: "batch_indicator_test", SchemaVersion: 2, Attribution: attr,
		PushedAt: "2026-12-20T10:00:05Z",
		Sessions: []contract.Session{{
			SessionID: "sess_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ExternalSessionID: "ext",
			Attribution: attr, StartedAt: "2026-12-20T10:00:00Z", Turns: []contract.Turn{},
			Actions: []contract.ActionEvent{
				{
					EventID: "evt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SessionID: "sess_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					Seq: 0, TS: "2026-12-20T10:00:01Z", ToolName: "Bash", Kind: "bash", ToolClass: "write",
					Input: "same-domain.com", TargetHost: "same-domain.com",
					DiffSHA256: hash, EventType: "command.exec", SourceType: "artifact", Confidence: "high",
					SubAgentID: "worker",
				},
				{
					EventID: "evt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SessionID: "sess_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					Seq: 1, TS: "2026-12-20T10:00:02Z", ToolName: "Bash", Kind: "bash", ToolClass: "write",
					Input: "same-domain.com beta-two.com gamma-three.com", EventType: "command.exec",
					SourceType: "artifact", Confidence: "high",
				},
			},
		}},
	}
	// Action extraction dedupes fields within one event.
	first := ExtractAction(&batch.Sessions[0].Actions[0])
	seen := map[string]int{}
	for _, v := range first {
		seen[v.Type+"|"+v.Value]++
	}
	if seen[TypeDomain+"|same-domain[.]com"] != 1 || seen[TypeHash+"|"+hash] != 1 {
		t.Fatalf("action extraction did not dedupe fields: %+v", first)
	}
	// Cardinality + pivot caps per run. Action 1 encounters same-domain and
	// the hash; later unseen domains (beta/gamma) are dropped once capped.
	got := Extract(batch, Options{MaxIndicators: 2, MaxPivots: 1})
	if len(got) != 2 {
		t.Fatalf("max indicators cap not applied: %+v", got)
	}
	if got[0].Type != TypeDomain || got[0].Value != "same-domain[.]com" ||
		got[1].Type != TypeHash || got[1].Value != hash {
		t.Fatalf("unexpected capped indicators: %+v", got)
	}
	same := got[0]
	if same.Count != 2 || same.FirstSeen != "2026-12-20T10:00:01Z" || same.LastSeen != "2026-12-20T10:00:02Z" ||
		len(same.Pivots) != 1 || same.Pivots[0].EventID != "evt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ||
		same.Pivots[0].SessionID != batch.Sessions[0].SessionID || same.Pivots[0].SubAgentID != "worker" ||
		same.Pivots[0].MachineID != "m_indicator" || same.Pivots[0].ToolSlug != "claude-code" {
		t.Fatalf("aggregate count/first/last/pivots wrong: %+v", same)
	}
}

func TestPublicAddressFiltering(t *testing.T) {
	for _, private := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.1.1", "::1", "fe80::1", "fc00::1", "0.0.0.0", "224.0.0.1"} {
		if IsPublicIPString(private) {
			t.Fatalf("%s must be suppressed", private)
		}
	}
	for _, public := range []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "2606:4700:4700::1111"} {
		if !IsPublicIPString(public) {
			t.Fatalf("%s must be accepted", public)
		}
	}
}
