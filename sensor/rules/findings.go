package rules

import (
	"encoding/json"
	"sort"

	"github.com/aperture-security/aperture/sensor/contract"
)

// LocalFinding is an observe-only rule match over a scan batch. It carries
// identifiers and rule metadata only: event inputs remain in the batch and
// are never duplicated into findings.
type LocalFinding struct {
	RuleID            string   `json:"ruleId"`
	RuleVersion       string   `json:"ruleVersion"`
	Severity          string   `json:"severity"`
	Title             string   `json:"title"`
	SessionID         string   `json:"sessionId"`
	ExternalSessionID string   `json:"externalSessionId"`
	ToolSlug          string   `json:"toolSlug"`
	MachineID         string   `json:"machineId"`
	AgentID           string   `json:"agentId"`
	EventID           string   `json:"eventId"`
	EventIDs          []string `json:"eventIds"`
	Sequence          bool     `json:"sequence"`
}

// EvaluateBatch runs all enabled rules over sessions/actions in a batch.
// Single-event rules emit one finding per matching session; sequence rules
// emit one per bounded sequence match with cited event identifiers.
func EvaluateBatch(engine *Engine, batch *contract.IngestBatch) []LocalFinding {
	var out []LocalFinding
	for _, session := range batch.Sessions {
		if len(session.Actions) == 0 {
			continue
		}
		events := make([]map[string]any, len(session.Actions))
		for i := range session.Actions {
			events[i] = actionEventMap(&session.Actions[i])
		}
		for _, id := range engine.EnabledIDs() {
			rule, _ := engine.Rule(id)
			if rule.Match != nil {
				var matchedEvents []string
				for i := range session.Actions {
					if engine.evalCondition(rule.Match, events[i]) {
						matchedEvents = append(matchedEvents, session.Actions[i].EventID)
						if len(matchedEvents) >= 20 {
							break
						}
					}
				}
				if len(matchedEvents) > 0 {
					out = append(out, LocalFinding{
						RuleID: rule.ID, RuleVersion: rule.Version, Severity: rule.Severity, Title: rule.Title,
						SessionID: session.SessionID, ExternalSessionID: session.ExternalSessionID,
						ToolSlug: session.Attribution.ToolSlug, MachineID: session.Attribution.MachineID, AgentID: session.Attribution.AgentID,
						EventID: matchedEvents[0], EventIDs: matchedEvents, Sequence: false,
					})
				}
				continue
			}
			if rule.Sequence != nil {
				for _, match := range engine.MatchSequence(rule, events) {
					eventIDs := make([]string, 0, len(match.EventIndexes))
					for _, idx := range match.EventIndexes {
						if idx >= 0 && idx < len(session.Actions) {
							eventIDs = append(eventIDs, session.Actions[idx].EventID)
						}
					}
					if len(eventIDs) == 0 {
						continue
					}
					out = append(out, LocalFinding{
						RuleID: rule.ID, RuleVersion: rule.Version, Severity: rule.Severity, Title: rule.Title,
						SessionID: session.SessionID, ExternalSessionID: session.ExternalSessionID,
						ToolSlug: session.Attribution.ToolSlug, MachineID: session.Attribution.MachineID, AgentID: session.Attribution.AgentID,
						EventID: eventIDs[0], EventIDs: eventIDs, Sequence: true,
					})
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].SessionID != out[j].SessionID {
			return out[i].SessionID < out[j].SessionID
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].EventID < out[j].EventID
	})
	return out
}

func actionEventMap(a *contract.ActionEvent) map[string]any {
	raw, _ := json.Marshal(a)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}
