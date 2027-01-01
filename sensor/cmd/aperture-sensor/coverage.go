package main

import (
	"time"

	"github.com/aperture-security/aperture/sensor/capabilities"
	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/push"
	"github.com/aperture-security/aperture/sensor/sources"
)

type coverageAgg struct {
	sessions int
	events   int
	last     time.Time
}

func parseCoverageTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// buildCoverageTelemetry joins the static capability registry with local
// source discovery, session/action counts, last observed timestamps, hook
// install state, and bounded parser diagnostics. It reports all surfaces so
// absence is visible too, and contains metadata only.
func buildCoverageTelemetry(batch *contract.IngestBatch, diags map[string]*sources.Diagnostics) []push.CoverageIntegration {
	agg := map[string]*coverageAgg{}
	noteTime := func(agent string, raw string) {
		a := agg[agent]
		if a == nil {
			a = &coverageAgg{}
			agg[agent] = a
		}
		if t := parseCoverageTime(raw); t.After(a.last) {
			a.last = t
		}
	}
	if batch != nil {
		for _, s := range batch.Sessions {
			slug := s.Attribution.ToolSlug
			a := agg[slug]
			if a == nil {
				a = &coverageAgg{}
				agg[slug] = a
			}
			a.sessions++
			a.events += len(s.Actions)
			for _, ev := range s.Actions {
				noteTime(slug, ev.TS)
			}
			if len(s.Actions) == 0 {
				if s.EndedAt != "" {
					noteTime(slug, s.EndedAt)
				} else {
					noteTime(slug, s.StartedAt)
				}
			}
		}
	}
	resolvedBundles := map[string]bool{}
	for _, discovered := range paths.Discover() {
		resolvedBundles[discovered.Bundle.Slug] = true
	}
	hooks := localHookStates()
	list := capabilities.All()
	out := make([]push.CoverageIntegration, 0, len(list))
	for _, c := range list {
		entry := push.CoverageIntegration{Agent: c.Agent}
		if a := agg[c.Agent]; a != nil {
			entry.Sessions = a.sessions
			entry.Events = a.events
			if !a.last.IsZero() {
				entry.LastObservedAt = a.last.UTC().Format(time.RFC3339)
			}
			if a.sessions > 0 {
				entry.Detected = true
			}
		}
		if !entry.Detected {
			for _, bundle := range c.PathBundles {
				if resolvedBundles[bundle] {
					entry.Detected = true
					break
				}
			}
		}
		if c.HookAdapter != "" {
			if h := hooks[c.HookAdapter]; h.path != "" || h.warning != "" {
				entry.HookInstalled = h.installed
			}
		}
		seen := map[string]bool{}
		addDiag := func(kind string, count int, message string) {
			if count <= 0 || len(entry.Diagnostics) >= 8 || seen[kind] {
				return
			}
			seen[kind] = true
			entry.Diagnostics = append(entry.Diagnostics, push.CoverageDiagnostic{Kind: kind, Count: count, Message: message})
		}
		for _, adapterSlug := range c.Adapters {
			if d, ok := diags[adapterSlug]; ok {
				for _, item := range d.List() {
					addDiag(item.Kind, item.Count, item.Message)
				}
			}
		}
		if c.HookAdapter != "" {
			if h := hooks[c.HookAdapter]; h.installed && h.degraded {
				addDiag("hook-status-warning", 1, "installed hook is degraded; check local auth token, runtime, and config")
			}
			if h := hooks[c.HookAdapter]; h.installed && h.advisory != "" {
				addDiag("hook-failure-mode-warning", 1, "installed hook has documented fail-open/unknown host or missing prompt-gate limitations; run hooks status")
			}
		}
		out = append(out, entry)
	}
	return out
}
