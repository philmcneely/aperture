// Package rules implements Aperture's closed declarative detection-rule
// format, canonical JSON IR, catalog loading, and reference evaluation
// semantics shared with the server implementation through contract fixtures.
package rules

const RuleSchemaVersion = 1

// Severity prioritizes findings; it never enables blocking by itself.
const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Rule is the canonical JSON IR. Source YAML omits schemaVersion (the
// compiler supplies it) and otherwise uses the same field names.
type Rule struct {
	SchemaVersion int        `json:"schemaVersion"`
	ID            string     `json:"id"`
	Version       string     `json:"version"`
	Title         string     `json:"title"`
	Description   string     `json:"description,omitempty"`
	Severity      string     `json:"severity"`
	Tags          []string   `json:"tags,omitempty"`
	Enabled       bool       `json:"enabled"`
	Enforce       bool       `json:"enforce"`
	DenyMessage   string     `json:"denyMessage,omitempty"`
	Match         *Condition `json:"match,omitempty"`
	Sequence      *Sequence  `json:"sequence,omitempty"`
}

// Sequence defines two to eight ordered event predicates with a bounded
// correlation window. Enforcement, when enabled, applies only to the final
// step.
type Sequence struct {
	WithinEvents int         `json:"withinEvents,omitempty"`
	Within       string      `json:"within,omitempty"`
	MaxMatches   int         `json:"maxMatches"`
	Steps        []Condition `json:"steps"`
}

// Condition is a closed predicate tree: exactly one of all, any, not, or a
// leaf field/op/value node. Values are JSON scalars or scalar arrays.
type Condition struct {
	All   []Condition `json:"all,omitempty" yaml:"all,omitempty"`
	Any   []Condition `json:"any,omitempty" yaml:"any,omitempty"`
	Not   *Condition  `json:"not,omitempty" yaml:"not,omitempty"`
	Field string      `json:"field,omitempty" yaml:"field,omitempty"`
	Op    string      `json:"op,omitempty" yaml:"op,omitempty"`
	Value any         `json:"value,omitempty" yaml:"value,omitempty"`
}

type ruleSource struct {
	ID          string          `yaml:"id"`
	Version     string          `yaml:"version"`
	Title       string          `yaml:"title"`
	Description string          `yaml:"description"`
	Severity    string          `yaml:"severity"`
	Tags        []string        `yaml:"tags"`
	Enabled     *bool           `yaml:"enabled"`
	Enforce     *bool           `yaml:"enforce"`
	DenyMessage string          `yaml:"denyMessage"`
	Match       *Condition      `yaml:"match"`
	Sequence    *sequenceSource `yaml:"sequence"`
}

type sequenceSource struct {
	WithinEvents int         `yaml:"withinEvents"`
	Within       string      `yaml:"within"`
	MaxMatches   *int        `yaml:"maxMatches"`
	Steps        []Condition `yaml:"steps"`
}

// RuleTests is the companion test format stored next to a rule file as
// <name>_tests.yaml.
type RuleTests struct {
	RuleID string     `yaml:"ruleId" json:"ruleId"`
	Cases  []TestCase `yaml:"cases" json:"cases"`
}

type TestCase struct {
	Name   string           `yaml:"name" json:"name"`
	Expect string           `yaml:"expect" json:"expect"` // match | no_match
	Events []map[string]any `yaml:"events" json:"events"`
}

// TestResult is the machine-readable result of one companion test file.
type TestResult struct {
	RuleID   string   `json:"ruleId"`
	Cases    int      `json:"cases"`
	Passed   bool     `json:"passed"`
	Failures []string `json:"failures,omitempty"`
}

// SequenceMatch names the ordered event indexes that completed a sequence.
type SequenceMatch struct {
	RuleID       string `json:"ruleId"`
	EventIndexes []int  `json:"eventIndexes"`
}
