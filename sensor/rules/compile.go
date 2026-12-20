package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

type fieldKind int

const (
	kindString fieldKind = iota
	kindNumber
	kindBool
	kindStrings
)

type fieldSpec struct {
	kind fieldKind
}

// eventFields is the closed rule-visible field vocabulary. Unknown fields
// fail compilation instead of silently missing every event.
var eventFields = map[string]fieldSpec{
	"eventId":                      {kindString},
	"sessionId":                    {kindString},
	"turnId":                       {kindString},
	"seq":                          {kindNumber},
	"ts":                           {kindString},
	"toolName":                     {kindString},
	"kind":                         {kindString},
	"toolClass":                    {kindString},
	"input":                        {kindString},
	"targetHost":                   {kindString},
	"targetPath":                   {kindString},
	"riskSignals":                  {kindStrings},
	"eventType":                    {kindString},
	"toolCallId":                   {kindString},
	"subAgentId":                   {kindString},
	"sourceType":                   {kindString},
	"sourceRef.sourcePath":         {kindString},
	"sourceRef.recordIndex":        {kindNumber},
	"sourceRef.recordSha256":       {kindString},
	"confidence":                   {kindString},
	"commandDialect":               {kindString},
	"decision":                     {kindString},
	"exitCode":                     {kindNumber},
	"durationMs":                   {kindNumber},
	"diffSha256":                   {kindString},
	"diffBytes":                    {kindNumber},
	"machineId":                    {kindString},
	"agentId":                      {kindString},
	"userEmail":                    {kindString},
	"shell.parsed":                 {kindBool},
	"shell.parseFailed":            {kindBool},
	"shell.commandNames":           {kindStrings},
	"shell.pipePairs":              {kindStrings},
	"shell.redirectTargets":        {kindStrings},
	"shell.redirectWriteTargets":   {kindStrings},
	"shell.wrapperNames":           {kindStrings},
	"shell.hasCommandSubstitution": {kindBool},
	"shell.hasBackground":          {kindBool},
}

var (
	ruleIDRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$`)
	versionRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	durationRe = regexp.MustCompile(`^([1-9][0-9]{0,8})(ms|s|m|h)$`)
	possessRe  = regexp.MustCompile(`[*+?]\+`)
	backrefRe  = regexp.MustCompile(`\\[1-9]`)
)

var allowedOps = map[string]bool{
	"eq": true, "ne": true, "in": true,
	"contains": true, "startsWith": true, "endsWith": true, "matches": true,
	"hasAny": true, "exists": true,
	"gt": true, "gte": true, "lt": true, "lte": true,
}

var severitySet = map[string]bool{
	SeverityInfo: true, SeverityLow: true, SeverityMedium: true,
	SeverityHigh: true, SeverityCritical: true,
}

// CompileRuleYAML strictly decodes one YAML rule document, applies defaults,
// normalizes values through JSON, and validates the canonical rule.
func CompileRuleYAML(data []byte) (Rule, error) {
	var src ruleSource
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&src); err != nil {
		if err == io.EOF {
			return Rule{}, fmt.Errorf("rule: empty document")
		}
		return Rule{}, fmt.Errorf("rule yaml: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Rule{}, fmt.Errorf("rule yaml: multiple documents are not allowed")
		}
		return Rule{}, fmt.Errorf("rule yaml: %w", err)
	}
	enabled, enforce := true, false
	if src.Enabled != nil {
		enabled = *src.Enabled
	}
	if src.Enforce != nil {
		enforce = *src.Enforce
	}
	r := Rule{
		SchemaVersion: RuleSchemaVersion,
		ID:            src.ID,
		Version:       src.Version,
		Title:         src.Title,
		Description:   src.Description,
		Severity:      src.Severity,
		Tags:          src.Tags,
		Enabled:       enabled,
		Enforce:       enforce,
		DenyMessage:   src.DenyMessage,
		Match:         src.Match,
	}
	if src.Sequence != nil {
		maxMatches := 1
		if src.Sequence.MaxMatches != nil {
			maxMatches = *src.Sequence.MaxMatches
		}
		r.Sequence = &Sequence{
			WithinEvents: src.Sequence.WithinEvents,
			Within:       src.Sequence.Within,
			MaxMatches:   maxMatches,
			Steps:        src.Sequence.Steps,
		}
	}
	return normalizeAndValidate(r)
}

// CompileRuleJSON decodes canonical IR strictly and validates it.
func CompileRuleJSON(data []byte) (Rule, error) {
	var r Rule
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Rule{}, fmt.Errorf("rule json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Rule{}, fmt.Errorf("rule json: trailing data")
	}
	return normalizeAndValidate(r)
}

func normalizeAndValidate(r Rule) (Rule, error) {
	if r.SchemaVersion == 0 {
		r.SchemaVersion = RuleSchemaVersion
	}
	if r.Sequence != nil && r.Sequence.MaxMatches == 0 {
		r.Sequence.MaxMatches = 1
	}
	// Normalize all decoded numbers/slices through the JSON boundary so Go
	// and TypeScript evaluators see identical scalar representations.
	raw, err := json.Marshal(r)
	if err != nil {
		return Rule{}, err
	}
	var normalized Rule
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return Rule{}, err
	}
	if err := ValidateRule(&normalized); err != nil {
		return Rule{}, err
	}
	return normalized, nil
}

// ValidateRule checks all closed-schema, bounds, type, and regex rules.
func ValidateRule(r *Rule) error {
	if r.SchemaVersion != RuleSchemaVersion {
		return fmt.Errorf("schemaVersion: must be %d, got %d", RuleSchemaVersion, r.SchemaVersion)
	}
	if !ruleIDRe.MatchString(r.ID) || len(r.ID) > 128 {
		return fmt.Errorf("id: must be dot-separated lowercase segments (max 128)")
	}
	if !versionRe.MatchString(r.Version) {
		return fmt.Errorf("version: required 1..32 chars [A-Za-z0-9._-]")
	}
	if strings.TrimSpace(r.Title) == "" || len(r.Title) > 200 {
		return fmt.Errorf("title: required, max 200 chars")
	}
	if len(r.Description) > 1000 {
		return fmt.Errorf("description: max 1000 chars")
	}
	if !severitySet[r.Severity] {
		return fmt.Errorf("severity: must be info|low|medium|high|critical")
	}
	if len(r.Tags) > 20 {
		return fmt.Errorf("tags: max 20")
	}
	for i, tag := range r.Tags {
		if tag == "" || len(tag) > 50 {
			return fmt.Errorf("tags[%d]: 1..50 chars", i)
		}
	}
	if len(r.DenyMessage) > 512 {
		return fmt.Errorf("denyMessage: max 512 bytes")
	}
	for _, ch := range r.DenyMessage {
		if unicode.IsControl(ch) {
			return fmt.Errorf("denyMessage: must be a single control-free line")
		}
	}
	if (r.Match == nil) == (r.Sequence == nil) {
		return fmt.Errorf("exactly one of match or sequence is required")
	}
	if r.Match != nil {
		nodes := 0
		if err := validateCondition(r.Match, "match", 0, &nodes); err != nil {
			return err
		}
	}
	if r.Sequence != nil {
		s := r.Sequence
		if len(s.Steps) < 2 || len(s.Steps) > 8 {
			return fmt.Errorf("sequence.steps: must contain 2..8 steps")
		}
		if s.Within == "" && s.WithinEvents == 0 {
			return fmt.Errorf("sequence: set withinEvents, within, or both")
		}
		if s.WithinEvents != 0 && (s.WithinEvents < len(s.Steps) || s.WithinEvents > 4096) {
			return fmt.Errorf("sequence.withinEvents: must be %d..4096", len(s.Steps))
		}
		if s.Within != "" {
			if _, err := ParseDurationMs(s.Within); err != nil {
				return fmt.Errorf("sequence.within: %w", err)
			}
		}
		if s.MaxMatches < 1 || s.MaxMatches > 16 {
			return fmt.Errorf("sequence.maxMatches: must be 1..16")
		}
		for i := range s.Steps {
			nodes := 0
			if err := validateCondition(&s.Steps[i], fmt.Sprintf("sequence.steps[%d]", i), 0, &nodes); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCondition(c *Condition, path string, depth int, nodes *int) error {
	if depth > 8 {
		return fmt.Errorf("%s: condition nesting depth max 8", path)
	}
	*nodes++
	if *nodes > 128 {
		return fmt.Errorf("%s: condition node count max 128", path)
	}
	branches := 0
	if c.All != nil {
		branches++
		if len(c.All) < 1 || len(c.All) > 32 {
			return fmt.Errorf("%s.all: must contain 1..32 conditions", path)
		}
		for i := range c.All {
			if err := validateCondition(&c.All[i], fmt.Sprintf("%s.all[%d]", path, i), depth+1, nodes); err != nil {
				return err
			}
		}
	}
	if c.Any != nil {
		branches++
		if len(c.Any) < 1 || len(c.Any) > 32 {
			return fmt.Errorf("%s.any: must contain 1..32 conditions", path)
		}
		for i := range c.Any {
			if err := validateCondition(&c.Any[i], fmt.Sprintf("%s.any[%d]", path, i), depth+1, nodes); err != nil {
				return err
			}
		}
	}
	if c.Not != nil {
		branches++
		if err := validateCondition(c.Not, path+".not", depth+1, nodes); err != nil {
			return err
		}
	}
	leaf := c.Field != "" || c.Op != "" || c.Value != nil
	if leaf {
		branches++
	}
	if branches != 1 {
		return fmt.Errorf("%s: exactly one of all, any, not, or field/op/value is required", path)
	}
	if !leaf {
		return nil
	}
	spec, ok := eventFields[c.Field]
	if !ok {
		return fmt.Errorf("%s.field: unknown event field %q", path, c.Field)
	}
	if !allowedOps[c.Op] {
		return fmt.Errorf("%s.op: unknown operator %q", path, c.Op)
	}
	if c.Value == nil {
		return fmt.Errorf("%s.value: required", path)
	}
	switch c.Op {
	case "eq", "ne":
		if !scalarCompatible(spec.kind, c.Value) {
			return fmt.Errorf("%s.value: type does not match field %s", path, c.Field)
		}
	case "in":
		values, ok := c.Value.([]any)
		if !ok || len(values) < 1 || len(values) > 64 {
			return fmt.Errorf("%s.value: in requires 1..64 scalar values", path)
		}
		for _, v := range values {
			if !scalarCompatible(spec.kind, v) {
				return fmt.Errorf("%s.value: in values must match field type", path)
			}
		}
	case "contains":
		if spec.kind != kindString && spec.kind != kindStrings {
			return fmt.Errorf("%s: contains requires string or string-array field", path)
		}
		if _, ok := c.Value.(string); !ok {
			return fmt.Errorf("%s.value: contains requires a string", path)
		}
	case "startsWith", "endsWith", "matches":
		if spec.kind != kindString {
			return fmt.Errorf("%s: %s requires string field", path, c.Op)
		}
		pattern, ok := c.Value.(string)
		if !ok || pattern == "" || len(pattern) > 512 {
			return fmt.Errorf("%s.value: %s requires a 1..512 character string", path, c.Op)
		}
		if c.Op == "matches" {
			if err := ValidatePattern(pattern); err != nil {
				return fmt.Errorf("%s.value: %w", path, err)
			}
		}
	case "hasAny":
		if spec.kind != kindStrings {
			return fmt.Errorf("%s: hasAny requires string-array field", path)
		}
		values, ok := c.Value.([]any)
		if !ok || len(values) < 1 || len(values) > 64 {
			return fmt.Errorf("%s.value: hasAny requires 1..64 strings", path)
		}
		for _, v := range values {
			if _, ok := v.(string); !ok {
				return fmt.Errorf("%s.value: hasAny values must be strings", path)
			}
		}
	case "exists":
		if _, ok := c.Value.(bool); !ok {
			return fmt.Errorf("%s.value: exists requires boolean", path)
		}
	case "gt", "gte", "lt", "lte":
		if spec.kind != kindNumber {
			return fmt.Errorf("%s: %s requires numeric field", path, c.Op)
		}
		if _, ok := numberValue(c.Value); !ok {
			return fmt.Errorf("%s.value: %s requires a number", path, c.Op)
		}
	}
	return nil
}

func scalarCompatible(kind fieldKind, v any) bool {
	switch kind {
	case kindString:
		_, ok := v.(string)
		return ok
	case kindNumber:
		_, ok := numberValue(v)
		return ok
	case kindBool:
		_, ok := v.(bool)
		return ok
	case kindStrings:
		// Array identity is expressed with hasAny/contains, not eq/ne.
		return false
	default:
		return false
	}
}

// ValidatePattern rejects constructs whose semantics differ between Go and
// JavaScript regular expressions and checks RE2 compilation.
func ValidatePattern(pattern string) error {
	if len(pattern) == 0 || len(pattern) > 512 {
		return fmt.Errorf("matches pattern must be 1..512 chars")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("invalid regex: %v", err)
	}
	check := pattern
	if strings.HasPrefix(check, "(?i)") {
		check = check[4:]
		if check == "" {
			return fmt.Errorf("regex has no expression after (?i)")
		}
	}
	for i := 0; i+1 < len(check); i++ {
		if check[i] == '(' && check[i+1] == '?' {
			if i+2 >= len(check) || check[i+2] != ':' {
				return fmt.Errorf("regex construct '(?' only supports leading '(?i)' and non-capturing '(?:'")
			}
		}
	}
	if strings.Contains(pattern, `\p{`) || strings.Contains(pattern, `\P{`) ||
		strings.Contains(pattern, `\k<`) || strings.Contains(pattern, `[[:`) ||
		strings.Contains(pattern, `\A`) || strings.Contains(pattern, `\z`) ||
		strings.Contains(pattern, `\Z`) {
		return fmt.Errorf("regex uses syntax outside the shared subset")
	}
	if backrefRe.MatchString(pattern) {
		return fmt.Errorf("regex backreferences are not supported")
	}
	if possessRe.MatchString(pattern) {
		return fmt.Errorf("regex possessive quantifiers are not supported")
	}
	return nil
}

// ParseDurationMs parses bounded Go-style duration strings used by sequence
// windows: integer plus ms, s, m, or h.
func ParseDurationMs(raw string) (int64, error) {
	m := durationRe.FindStringSubmatch(raw)
	if m == nil {
		return 0, fmt.Errorf("duration %q must be <positive-int><ms|s|m|h>", raw)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("duration %q out of range", raw)
	}
	var mult int64
	switch m[2] {
	case "ms":
		mult = 1
	case "s":
		mult = 1000
	case "m":
		mult = 60_000
	case "h":
		mult = 3_600_000
	}
	if n > 31_536_000_000/mult {
		return 0, fmt.Errorf("duration %q exceeds one year", raw)
	}
	return n * mult, nil
}

// NumberValue exposes the evaluator's numeric normalization for callers that
// build event views from database rows or JSON.
func NumberValue(v any) (float64, bool) { return numberValue(v) }

func numberValue(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}
