package enforce

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"testing"
	"time"
)

func postDecision(t *testing.T, client *http.Client, addr string, body []byte) Decision {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/decide", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("decision request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("decision status=%d body=%s", resp.StatusCode, data)
	}
	var d Decision
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		t.Fatalf("decode decision: %v", err)
	}
	return d
}

// TestDecisionEndpointP95Latency guards the hook deadline target: warm
// loopback decisions must stay far below 250 ms p95. It uses real HTTP
// round trips and covers allow, hold, and block responses.
func TestDecisionEndpointP95Latency(t *testing.T) {
	e := NewEngine(nil)
	addr, stop, err := e.Serve("tok", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	client := &http.Client{Timeout: 2 * time.Second}
	bodies := [][]byte{
		[]byte(`{"agentId":"a","toolName":"Read","toolClass":"read"}`),
		[]byte(`{"agentId":"a","toolName":"Bash","toolClass":"write"}`),
		[]byte(`{"agentId":"a","toolName":"Bash","toolClass":"destructive"}`),
		[]byte(`{"agentId":"a","toolName":"Bash","toolClass":"dangerous"}`),
	}
	want := []string{"allow", "allow", "hold", "block"}

	// Warm the listener and the HTTP keep-alive connection.
	for i := 0; i < 25; i++ {
		idx := i % len(bodies)
		if got := postDecision(t, client, addr, bodies[idx]).Decision; got != want[idx] {
			t.Fatalf("warmup decision[%d]=%s want %s", i, got, want[idx])
		}
	}

	const samples = 200
	const p95Deadline = 250 * time.Millisecond
	durations := make([]time.Duration, 0, samples)
	for i := 0; i < samples; i++ {
		idx := i % len(bodies)
		start := time.Now()
		d := postDecision(t, client, addr, bodies[idx])
		elapsed := time.Since(start)
		if d.Decision != want[idx] {
			t.Fatalf("decision[%d]=%s want %s", i, d.Decision, want[idx])
		}
		durations = append(durations, elapsed)
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p95 := durations[(len(durations)-1)*95/100]
	if p95 > p95Deadline {
		t.Fatalf("decision p95=%v exceeds %v (samples=%d)", p95, p95Deadline, samples)
	}
	t.Logf("decision endpoint p95=%v over %d warm samples", p95, samples)
}

func TestDecisionEndpointStalePolicyFailsClosed(t *testing.T) {
	p := DefaultPolicy()
	p.TTL = 10 * time.Millisecond
	p.FetchedAt = time.Now().Add(-time.Second)
	e := NewEngine(p)
	addr, stop, err := e.Serve("tok", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	d := postDecision(t, &http.Client{Timeout: 2 * time.Second}, addr,
		[]byte(`{"agentId":"a","toolName":"Read","toolClass":"read"}`))
	if d.Decision != "hold" || d.Rule != "policy-stale" {
		t.Fatalf("stale policy endpoint decision must fail closed: %+v", d)
	}
}

func TestDecisionEndpointConcurrentMalformedFailsClosed(t *testing.T) {
	e := NewEngine(nil)
	addr, stop, err := e.Serve("tok", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	client := &http.Client{Timeout: 2 * time.Second}
	const workers = 24
	const perWorker = 5
	errCh := make(chan error, workers*perWorker)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/decide", bytes.NewReader([]byte("not-json")))
				if err != nil {
					errCh <- err
					return
				}
				req.Header.Set("Authorization", "Bearer tok")
				resp, err := client.Do(req)
				if err != nil {
					errCh <- err
					return
				}
				var d Decision
				decodeErr := json.NewDecoder(resp.Body).Decode(&d)
				_ = resp.Body.Close()
				if decodeErr != nil {
					errCh <- decodeErr
					return
				}
				if resp.StatusCode != http.StatusOK || d.Decision != "hold" || d.Rule != "bad-request" {
					errCh <- fmt.Errorf("malformed status=%d decision=%+v", resp.StatusCode, d)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func BenchmarkDecisionEvaluate(b *testing.B) {
	e := NewEngine(nil)
	req := Request{AgentID: "bench", ToolName: "Bash", ToolClass: "write", Command: "ls"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Evaluate(req)
	}
}
