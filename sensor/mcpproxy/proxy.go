// Package mcpproxy is the opt-in MCP enforcement shim (plan U10).
//
// MCP clients point at this local proxy instead of the real server.
// Every tools/call passes the decision point BEFORE forwarding; the
// tool list can be scoped per agent. stdio transport: newline-delimited
// JSON-RPC over stdin/stdout of the wrapped server process.
//
// Fail-closed: a decision-engine problem holds the call (JSON-RPC
// error), never forwards it.
package mcpproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"strings"
	"sync"

	"github.com/aperture-security/aperture/sensor/enforce"
	"github.com/aperture-security/aperture/sensor/redact"
)

// Proxy wraps one stdio MCP server.
type Proxy struct {
	Engine  *enforce.Engine
	AgentID string
	// AllowedTools scopes the agent (empty = all tools visible).
	AllowedTools []string
	// RedactResults strips sensitive fields from tool results before the
	// agent sees them (least privilege applied to the RESPONSE, plan U10).
	RedactResults bool
	// SensitiveFields are JSON keys stripped from results when redacting.
	SensitiveFields []string
}

// defaultSensitiveFields: columns that routinely ride along in tool
// results but rarely belong in model context.
var defaultSensitiveFields = []string{
	"password", "passwd", "secret", "token", "api_key", "apiKey",
	"access_token", "refresh_token", "private_key", "ssn", "salary",
	"credit_card", "card_number", "cvv",
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type callParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// classifyTool maps an MCP tool name to a consequence class. Org
// overrides land via config; defaults are conservative: unknown tools
// are 'write' (routed through policy), destructive verbs escalate.
func classifyTool(name string) string {
	l := strings.ToLower(name)
	switch {
	case strings.Contains(l, "delete") || strings.Contains(l, "drop") ||
		strings.Contains(l, "destroy") || strings.Contains(l, "truncate"):
		return "destructive"
	case strings.Contains(l, "send") || strings.Contains(l, "post") ||
		strings.Contains(l, "email") || strings.Contains(l, "upload"):
		return "sensitive"
	case strings.HasPrefix(l, "get_") || strings.HasPrefix(l, "list_") ||
		strings.HasPrefix(l, "read_") || strings.HasPrefix(l, "search_"):
		return "read"
	default:
		return "write"
	}
}

func (p *Proxy) allowed(name string) bool {
	if len(p.AllowedTools) == 0 {
		return true
	}
	for _, t := range p.AllowedTools {
		if t == name {
			return true
		}
	}
	return false
}

// argString returns the first string-valued argument among keys.
func argString(args map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := args[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// hostFromArgURL extracts a hostname from a URL argument ("" if none).
func hostFromArgURL(s string) string {
	if s == "" || !strings.Contains(s, "://") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// Run pumps client stdin → server and server stdout → client, gating
// tools/call requests. Returns when either side closes.
func (p *Proxy) Run(clientIn io.Reader, clientOut io.Writer, command string, args []string) error {
	cmd := exec.Command(command, args...)
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("mcpproxy: start upstream: %w", err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	var outMu sync.Mutex
	writeClient := func(msg []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = clientOut.Write(append(msg, '\n'))
	}

	var wg sync.WaitGroup
	// Server → client passthrough. Responses to gated calls carry tool
	// results; when RedactResults is on, sensitive fields are stripped
	// before the agent sees them.
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := sc.Bytes()
			if p.RedactResults {
				line = p.redactLine(line)
			}
			writeClient(line)
		}
	}()

	sc := bufio.NewScanner(clientIn)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		var msg rpcMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			_, _ = serverIn.Write(append(line, '\n')) // not JSON-RPC: pass through
			continue
		}
		if msg.Method != "tools/call" {
			_, _ = serverIn.Write(append(line, '\n'))
			continue
		}
		var cp callParams
		if err := json.Unmarshal(msg.Params, &cp); err != nil || cp.Name == "" {
			writeClient(errorResponse(msg.ID, -32602, "Aperture: malformed tools/call — held (fail closed)"))
			continue
		}
		if !p.allowed(cp.Name) {
			writeClient(errorResponse(msg.ID, -32001, fmt.Sprintf("Aperture: tool %q outside agent scope", cp.Name)))
			continue
		}
		d := p.Engine.Evaluate(enforce.Request{
			AgentID:    p.AgentID,
			ToolName:   cp.Name,
			ToolClass:  classifyTool(cp.Name),
			Command:    argString(cp.Arguments, "command", "cmd", "script"),
			TargetHost: hostFromArgURL(argString(cp.Arguments, "url", "uri", "endpoint")),
		})
		switch d.Decision {
		case "allow":
			_, _ = serverIn.Write(append(line, '\n'))
		case "hold":
			writeClient(errorResponse(msg.ID, -32002, fmt.Sprintf("Aperture hold (%s): awaiting owner approval", d.Rule)))
		default:
			writeClient(errorResponse(msg.ID, -32003, fmt.Sprintf("Aperture block (%s): %s", d.Rule, d.Reason)))
		}
	}
	// Drain the response pump before returning so forwarded results are
	// never lost to the caller's teardown.
	_ = serverIn.Close()
	wg.Wait()
	return sc.Err()
}

// redactLine strips sensitive keys from a JSON-RPC result, recursively.
// Non-JSON or non-result lines pass through unchanged. Secret-shaped
// VALUES anywhere in the result are also masked (redact.Text).
func (p *Proxy) redactLine(line []byte) []byte {
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		return line
	}
	raw, ok := msg["result"]
	if !ok {
		return line
	}
	var result any
	if err := json.Unmarshal(raw, &result); err != nil {
		return line
	}
	fields := p.SensitiveFields
	if len(fields) == 0 {
		fields = defaultSensitiveFields
	}
	sensitive := map[string]bool{}
	for _, f := range fields {
		sensitive[strings.ToLower(f)] = true
	}
	cleaned := redactValue(result, sensitive)
	out, err := json.Marshal(cleaned)
	if err != nil {
		return line
	}
	msg["result"] = out
	full, err := json.Marshal(msg)
	if err != nil {
		return line
	}
	return full
}

func redactValue(v any, sensitive map[string]bool) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if sensitive[strings.ToLower(k)] {
				out[k] = "[REDACTED by Aperture]"
				continue
			}
			out[k] = redactValue(val, sensitive)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = redactValue(val, sensitive)
		}
		return out
	case string:
		return redact.Text(t)
	default:
		return v
	}
}

func errorResponse(id json.RawMessage, code int, message string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}
