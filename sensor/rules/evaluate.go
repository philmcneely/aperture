package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Engine owns a validated rule set and precompiled regular expressions.
type Engine struct {
	rules   map[string]Rule
	enabled []string
	regex   map[string]*regexp.Regexp
}

// NewEngine validates and compiles a set of canonical rules.
func NewEngine(list []Rule) (*Engine, error) {
	e := &Engine{rules: map[string]Rule{}, regex: map[string]*regexp.Regexp{}}
	for i := range list {
		r := list[i]
		if err := ValidateRule(&r); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		if _, dup := e.rules[r.ID]; dup {
			return nil, fmt.Errorf("duplicate rule id %q", r.ID)
		}
		e.rules[r.ID] = r
		if r.Enabled {
			e.enabled = append(e.enabled, r.ID)
		}
		if err := e.cachePatterns(&r); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
	}
	sort.Strings(e.enabled)
	return e, nil
}

func (e *Engine) cachePatterns(r *Rule) error {
	patterns := make([]string, 0)
	var walk func(*Condition)
	walk = func(c *Condition) {
		if c == nil {
			return
		}
		for i := range c.All {
			walk(&c.All[i])
		}
		for i := range c.Any {
			walk(&c.Any[i])
		}
		walk(c.Not)
		if c.Op == "matches" {
			if pattern, ok := c.Value.(string); ok {
				patterns = append(patterns, pattern)
			}
		}
	}
	if r.Match != nil {
		walk(r.Match)
	}
	if r.Sequence != nil {
		for i := range r.Sequence.Steps {
			walk(&r.Sequence.Steps[i])
		}
	}
	for _, pattern := range patterns {
		if _, exists := e.regex[pattern]; exists {
			continue
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return err
		}
		e.regex[pattern] = re
	}
	return nil
}

// EnabledIDs returns enabled effective rule IDs in deterministic order.
func (e *Engine) EnabledIDs() []string {
	return append([]string(nil), e.enabled...)
}

// Rule returns a copy of a compiled rule.
func (e *Engine) Rule(id string) (Rule, bool) {
	r, ok := e.rules[id]
	return r, ok
}

func (e *Engine) enabledRule(id string) (Rule, bool) {
	r, ok := e.rules[id]
	if !ok || !r.Enabled {
		return Rule{}, false
	}
	return r, true
}

// MatchEvent evaluates one event against a single-event rule. Disabled rules
// never match.
func (e *Engine) MatchEvent(ruleID string, event map[string]any) bool {
	r, ok := e.enabledRule(ruleID)
	if !ok || r.Match == nil {
		return false
	}
	return e.evalCondition(r.Match, event)
}

// EvaluateEvent evaluates a condition tree against one event.
func (e *Engine) EvaluateEvent(ruleID string, event map[string]any) (bool, error) {
	r, ok := e.enabledRule(ruleID)
	if !ok {
		return false, fmt.Errorf("unknown or disabled rule %q", ruleID)
	}
	if r.Match != nil {
		return e.evalCondition(r.Match, event), nil
	}
	ok, _, err := e.EvaluateSequence(r, []map[string]any{event})
	return ok, err
}

// --- Internal condition evaluation -------------------------------------

type eventLookup struct {
	value  any
	exists bool
}

func lookupField(event map[string]any, field string) eventLookup {
	if strings.HasPrefix(field, "shell.") {
		return shellField(event, field)
	}
	if strings.HasPrefix(field, "sourceRef.") {
		raw, ok := event["sourceRef"]
		if !ok {
			return eventLookup{}
		}
		nested, ok := raw.(map[string]any)
		if !ok {
			return eventLookup{}
		}
		v, ok := nested[strings.TrimPrefix(field, "sourceRef.")]
		if !ok || v == nil {
			return eventLookup{}
		}
		return eventLookup{value: v, exists: true}
	}
	v, ok := event[field]
	if !ok || v == nil {
		return eventLookup{}
	}
	return eventLookup{value: v, exists: true}
}

func (e *Engine) evalCondition(c *Condition, event map[string]any) bool {
	if c == nil {
		return false
	}
	if c.All != nil {
		for i := range c.All {
			if !e.evalCondition(&c.All[i], event) {
				return false
			}
		}
		return true
	}
	if c.Any != nil {
		for i := range c.Any {
			if e.evalCondition(&c.Any[i], event) {
				return true
			}
		}
		return false
	}
	if c.Not != nil {
		return !e.evalCondition(c.Not, event)
	}
	got := lookupField(event, c.Field)
	switch c.Op {
	case "exists":
		want, _ := c.Value.(bool)
		return got.exists == want
	case "eq":
		return got.exists && equalScalar(got.value, c.Value)
	case "ne":
		return got.exists && !equalScalar(got.value, c.Value)
	case "in":
		if !got.exists {
			return false
		}
		for _, want := range scalarSlice(c.Value) {
			if equalScalar(got.value, want) {
				return true
			}
		}
		return false
	case "contains":
		if !got.exists {
			return false
		}
		want, _ := c.Value.(string)
		if s, ok := got.value.(string); ok {
			return strings.Contains(s, want)
		}
		for _, item := range scalarSlice(got.value) {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
		return false
	case "startsWith", "endsWith":
		s, ok := got.value.(string)
		if !got.exists || !ok {
			return false
		}
		want, _ := c.Value.(string)
		if c.Op == "startsWith" {
			return strings.HasPrefix(s, want)
		}
		return strings.HasSuffix(s, want)
	case "matches":
		s, ok := got.value.(string)
		if !got.exists || !ok {
			return false
		}
		pattern, _ := c.Value.(string)
		re := e.regex[pattern]
		return re != nil && re.MatchString(s)
	case "hasAny":
		if !got.exists {
			return false
		}
		actual := map[string]bool{}
		for _, item := range scalarSlice(got.value) {
			if s, ok := item.(string); ok {
				actual[s] = true
			}
		}
		for _, want := range scalarSlice(c.Value) {
			if s, ok := want.(string); ok && actual[s] {
				return true
			}
		}
		return false
	case "gt", "gte", "lt", "lte":
		if !got.exists {
			return false
		}
		a, ok1 := numberValue(got.value)
		b, ok2 := numberValue(c.Value)
		if !ok1 || !ok2 {
			return false
		}
		switch c.Op {
		case "gt":
			return a > b
		case "gte":
			return a >= b
		case "lt":
			return a < b
		default:
			return a <= b
		}
	default:
		return false
	}
}

func equalScalar(a, b any) bool {
	if as, ok := a.(string); ok {
		bs, ok := b.(string)
		return ok && as == bs
	}
	if ab, ok := a.(bool); ok {
		bb, ok := b.(bool)
		return ok && ab == bb
	}
	if an, ok := numberValue(a); ok {
		bn, ok := numberValue(b)
		return ok && an == bn
	}
	return false
}

func scalarSlice(v any) []any {
	switch xs := v.(type) {
	case []any:
		return xs
	case []string:
		out := make([]any, len(xs))
		for i := range xs {
			out[i] = xs[i]
		}
		return out
	default:
		return nil
	}
}

// --- Sequences ----------------------------------------------------------

func parseTS(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

func withinTimeOK(first, last map[string]any, ms int64) bool {
	if ms <= 0 {
		return true
	}
	aRaw, aok := first["ts"].(string)
	bRaw, bok := last["ts"].(string)
	if !aok || !bok {
		return false
	}
	a, ok1 := parseTS(aRaw)
	b, ok2 := parseTS(bRaw)
	if !ok1 || !ok2 || b.Before(a) {
		return false
	}
	return b.Sub(a) <= time.Duration(ms)*time.Millisecond
}

// EvaluateSequence finds ordered matches for a sequence rule. Callers pass
// events already partitioned to one session/source; the bounded match list
// is capped by maxMatches.
func (e *Engine) EvaluateSequence(rule Rule, events []map[string]any) (bool, []SequenceMatch, error) {
	if rule.Sequence == nil {
		return false, nil, nil
	}
	if !rule.Enabled {
		return false, nil, nil
	}
	matches := e.MatchSequence(rule, events)
	return len(matches) > 0, matches, nil
}

// MatchSequence returns deterministic non-overlapping sequence matches.
func (e *Engine) MatchSequence(rule Rule, events []map[string]any) []SequenceMatch {
	if rule.Sequence == nil || !rule.Enabled {
		return nil
	}
	s := rule.Sequence
	steps := s.Steps
	maxMatches := s.MaxMatches
	if maxMatches < 1 {
		maxMatches = 1
	}
	withinMs := int64(0)
	if s.Within != "" {
		withinMs, _ = ParseDurationMs(s.Within)
	}
	var out []SequenceMatch
	for start := 0; start < len(events) && len(out) < maxMatches; start++ {
		if !e.evalCondition(&steps[0], events[start]) {
			continue
		}
		indexes := []int{start}
		cursor := start + 1
		complete := true
		for step := 1; step < len(steps); step++ {
			limit := len(events)
			if s.WithinEvents > 0 {
				windowEnd := start + s.WithinEvents
				if windowEnd < limit {
					limit = windowEnd
				}
			}
			found := -1
			for i := cursor; i < limit; i++ {
				if withinMs > 0 && !withinTimeOK(events[start], events[i], withinMs) {
					continue
				}
				if e.evalCondition(&steps[step], events[i]) {
					found = i
					break
				}
			}
			if found < 0 {
				complete = false
				break
			}
			indexes = append(indexes, found)
			cursor = found + 1
		}
		if complete {
			out = append(out, SequenceMatch{RuleID: rule.ID, EventIndexes: indexes})
			start = indexes[len(indexes)-1] // continue after the completing event
		}
	}
	return out
}

// MatchStream runs any rule over an ordered event stream.
func (e *Engine) MatchStream(ruleID string, events []map[string]any) (bool, []SequenceMatch) {
	r, ok := e.enabledRule(ruleID)
	if !ok {
		return false, nil
	}
	if r.Sequence != nil {
		m := e.MatchSequence(r, events)
		return len(m) > 0, m
	}
	for _, ev := range events {
		if e.evalCondition(r.Match, ev) {
			return true, nil
		}
	}
	return false, nil
}
