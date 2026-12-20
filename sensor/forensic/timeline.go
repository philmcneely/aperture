// Package forensic builds read-only investigation views and portable case
// inputs from reconstructed agent sessions.
package forensic

import (
	"sort"

	"github.com/aperture-security/aperture/sensor/contract"
)

type Timeline struct {
	Sessions []TimelineSession `json:"sessions"`
}

type TimelineSession struct {
	SessionID         string          `json:"sessionId"`
	ExternalSessionID string          `json:"externalSessionId"`
	SourceAgent       string          `json:"sourceAgent"`
	SourceType        string          `json:"sourceType"`
	UserEmail         string          `json:"userEmail,omitempty"`
	MachineID         string          `json:"machineId,omitempty"`
	Hostname          string          `json:"hostname,omitempty"`
	StartedAt         string          `json:"startedAt"`
	EndedAt           string          `json:"endedAt,omitempty"`
	RepoRemote        string          `json:"repoRemote,omitempty"`
	GitBranch         string          `json:"gitBranch,omitempty"`
	ParentSessionID   string          `json:"parentSessionId,omitempty"`
	SessionTreeID     string          `json:"sessionTreeId,omitempty"`
	SubAgentID        string          `json:"subAgentId,omitempty"`
	Tags              []string        `json:"tags,omitempty"`
	EventCount        int             `json:"eventCount"`
	Events            []TimelineEvent `json:"events"`
}

type TimelineEvent struct {
	EventID        string              `json:"eventId"`
	TurnID         string              `json:"turnId,omitempty"`
	Seq            int                 `json:"seq"`
	TS             string              `json:"timestamp"`
	EventType      string              `json:"eventType"`
	ToolName       string              `json:"toolName"`
	Kind           string              `json:"kind"`
	ToolClass      string              `json:"toolClass"`
	ToolCallID     string              `json:"toolCallId,omitempty"`
	SubAgentID     string              `json:"subAgentId,omitempty"`
	Input          string              `json:"input,omitempty"`
	TargetHost     string              `json:"targetHost,omitempty"`
	TargetPath     string              `json:"targetPath,omitempty"`
	RiskSignals    []string            `json:"riskSignals,omitempty"`
	SourceType     string              `json:"sourceType,omitempty"`
	SourceRef      *contract.SourceRef `json:"sourceRef,omitempty"`
	Confidence     string              `json:"confidence,omitempty"`
	CommandDialect string              `json:"commandDialect,omitempty"`
	Decision       string              `json:"decision,omitempty"`
	ExitCode       *int                `json:"exitCode,omitempty"`
	DurationMS     *int64              `json:"durationMs,omitempty"`
}

func defaultEventType(a contract.ActionEvent) string {
	if a.EventType != "" {
		return a.EventType
	}
	return contract.DefaultEventType(a.Kind)
}

// BuildTimeline groups reconstructed sessions and orders events
// chronologically. Redacted input is omitted unless explicitly requested.
func BuildTimeline(sessions []contract.Session, includeInput bool) Timeline {
	out := Timeline{Sessions: make([]TimelineSession, 0, len(sessions))}
	for _, s := range sessions {
		actions := append([]contract.ActionEvent(nil), s.Actions...)
		sort.SliceStable(actions, func(i, j int) bool {
			if actions[i].TS != actions[j].TS {
				return actions[i].TS < actions[j].TS
			}
			if actions[i].Seq != actions[j].Seq {
				return actions[i].Seq < actions[j].Seq
			}
			return actions[i].EventID < actions[j].EventID
		})
		ts := TimelineSession{
			SessionID: s.SessionID, ExternalSessionID: s.ExternalSessionID,
			SourceAgent: s.Attribution.ToolSlug, SourceType: "artifact",
			UserEmail: s.Attribution.UserEmail, MachineID: s.Attribution.MachineID,
			Hostname: s.Attribution.Hostname, StartedAt: s.StartedAt, EndedAt: s.EndedAt,
			RepoRemote: s.RepoRemote, GitBranch: s.GitBranch,
			ParentSessionID: s.ParentSessionID, SessionTreeID: s.SessionTreeID,
			SubAgentID: s.SubAgentID, Tags: append([]string(nil), s.Tags...),
			EventCount: len(actions), Events: make([]TimelineEvent, 0, len(actions)),
		}
		for _, a := range actions {
			ev := TimelineEvent{
				EventID: a.EventID, TurnID: a.TurnID, Seq: a.Seq, TS: a.TS,
				EventType: defaultEventType(a), ToolName: a.ToolName,
				Kind: a.Kind, ToolClass: a.ToolClass, ToolCallID: a.ToolCallID,
				SubAgentID: a.SubAgentID, TargetHost: a.TargetHost, TargetPath: a.TargetPath,
				RiskSignals: append([]string(nil), a.RiskSignals...),
				SourceType:  a.SourceType, SourceRef: a.SourceRef, Confidence: a.Confidence,
				CommandDialect: a.CommandDialect, Decision: a.Decision,
				ExitCode: a.ExitCode, DurationMS: a.DurationMS,
			}
			if includeInput {
				ev.Input = a.Input
			}
			ts.Events = append(ts.Events, ev)
		}
		out.Sessions = append(out.Sessions, ts)
	}
	sort.SliceStable(out.Sessions, func(i, j int) bool {
		if out.Sessions[i].StartedAt != out.Sessions[j].StartedAt {
			return out.Sessions[i].StartedAt < out.Sessions[j].StartedAt
		}
		return out.Sessions[i].SessionID < out.Sessions[j].SessionID
	})
	return out
}
