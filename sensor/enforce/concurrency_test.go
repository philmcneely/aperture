package enforce

import (
	"fmt"
	"sync"
	"testing"
)

func TestEngineConcurrentEvaluateAndKillSwitch(t *testing.T) {
	e := NewEngine(DefaultPolicy())
	stop := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan string, 1)
	report := func(msg string) {
		select {
		case errCh <- msg:
		default:
		}
	}
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := Request{AgentID: "agent-a", ToolName: "Bash", ToolClass: "write"}
			for {
				select {
				case <-stop:
					return
				default:
				}
				d := e.Evaluate(req)
				if d.Decision != "allow" && d.Decision != "block" {
					report(fmt.Sprintf("unexpected decision during kill-switch updates: %+v", d))
					return
				}
				if d.Rule == "kill-switch:global" && d.Decision != "block" {
					report(fmt.Sprintf("global halt returned non-block: %+v", d))
					return
				}
			}
		}()
	}
	for i := 0; i < 500; i++ {
		e.Update(DefaultPolicy())
		e.Revoke("agent-b")
		if i%3 == 0 {
			e.Halt()
		}
	}
	e.Update(DefaultPolicy())
	e.Halt()
	if d := e.Evaluate(Request{AgentID: "agent-z", ToolClass: "read"}); d.Decision != "block" || d.Rule != "kill-switch:global" {
		report(fmt.Sprintf("global halt not visible after concurrent updates: %+v", d))
	}
	close(stop)
	wg.Wait()
	select {
	case msg := <-errCh:
		t.Fatal(msg)
	default:
	}
}
