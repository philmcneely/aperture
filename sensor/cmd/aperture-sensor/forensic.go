package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aperture-security/aperture/sensor/capabilities"
	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/forensic"
	"github.com/aperture-security/aperture/sensor/hooksinstall"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

type agentInventory struct {
	Agent          string            `json:"agent"`
	Installed      bool              `json:"installed"`
	Forensic       bool              `json:"forensic"`
	LiveCapture    bool              `json:"liveCapture"`
	PreAction      bool              `json:"preAction"`
	Managed        bool              `json:"managed"`
	Enforcement    string            `json:"enforcement"`
	Verification   string            `json:"verification"`
	OS             []string          `json:"os"`
	OSVerification map[string]string `json:"osVerification"`
	Labels         []string          `json:"labels"`
	Deferred       []string          `json:"deferred,omitempty"`
	Unsupported    []string          `json:"unsupported,omitempty"`
	Bundles        []string          `json:"bundles,omitempty"`
	HookAdapter    string            `json:"hookAdapter,omitempty"`
	HookInstalled  bool              `json:"hookInstalled"`
	HookDegraded   bool              `json:"hookDegraded,omitempty"`
	HookPath       string            `json:"hookPath,omitempty"`
	HookWarning    string            `json:"hookWarning,omitempty"`
	HookAdvisory   string            `json:"hookAdvisory,omitempty"`
	Next           string            `json:"next,omitempty"`
}

type hookState struct {
	installed bool
	degraded  bool
	path      string
	warning   string
	advisory  string
}

func localHookStates() map[string]hookState {
	home, _ := os.UserHomeDir()
	states := map[string]hookState{}
	for _, adapter := range hooksinstall.AllAdapters() {
		info := adapter.Info()
		status, err := adapter.Status(home, hooksinstall.InstallOptions{Scope: hooksinstall.ScopeUser})
		if err != nil {
			states[info.ID] = hookState{warning: err.Error()}
			continue
		}
		states[info.ID] = hookState{
			installed: status.Installed, degraded: status.Degraded,
			path: status.Path, warning: strings.Join(status.Warnings, "; "),
			advisory: strings.Join(status.Advisories, "; "),
		}
	}
	return states
}

func bundleForAgent(agent string) []string {
	switch agent {
	case "cline":
		return []string{"cline-ext", "cline-standalone"}
	case "cline-standalone":
		return []string{"cline-standalone"}
	case "kilo":
		return []string{"kilo-ext"}
	case "roo":
		return []string{"roo-ext"}
	case "cursor":
		return []string{"cursor"}
	case "cursor-cli":
		return []string{"cursor"}
	default:
		return []string{agent}
	}
}

func cmdAgents(args []string) error {
	fs := flag.NewFlagSet("agents", flag.ContinueOnError)
	showAll := fs.Bool("all", false, "include agents without local config/artifacts")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	discovered := paths.Discover()
	bundleSlugs := map[string]bool{}
	for _, d := range discovered {
		bundleSlugs[d.Bundle.Slug] = true
	}
	hooks := localHookStates()

	var rows []agentInventory
	for _, c := range capabilities.All() {
		var matched []string
		for _, prefix := range bundleForAgent(c.Agent) {
			for slug := range bundleSlugs {
				if slug == prefix || strings.HasPrefix(slug, prefix+".") ||
					(c.Agent == "cline" && slug == "cline-standalone") {
					matched = append(matched, slug)
				}
			}
		}
		row := agentInventory{
			Agent: c.Agent, Installed: len(matched) > 0, Forensic: c.Forensic,
			LiveCapture: c.LiveCapture, PreAction: c.PreAction, Managed: c.Managed,
			Enforcement: c.Enforcement, Verification: c.Verification,
			OS: append([]string(nil), c.OS...), OSVerification: map[string]string{},
			Labels:   append([]string(nil), c.Labels...),
			Deferred: append([]string(nil), c.Deferred...), Unsupported: append([]string(nil), c.Unsupported...),
			Bundles: matched,
		}
		for k, v := range c.OSVerification {
			row.OSVerification[k] = v
		}
		if adapterID := c.HookAdapter; adapterID != "" {
			row.HookAdapter = adapterID
			if h := hooks[adapterID]; h.path != "" || h.warning != "" {
				row.HookInstalled = h.installed
				row.HookDegraded = h.degraded
				row.HookPath = h.path
				row.HookWarning = h.warning
				row.HookAdvisory = h.advisory
			}
		}
		switch {
		case row.HookInstalled && row.HookDegraded:
			row.Next = "hook degraded — check token/runtime/config"
		case row.HookInstalled:
			row.Next = "hook installed"
		case row.Installed && row.LiveCapture && row.HookAdapter != "":
			row.Next = "aperture-sensor hooks install --tool " + row.HookAdapter
		case row.Installed:
			row.Next = "aperture-sensor timeline"
		default:
			row.Next = "no local artifacts detected"
		}
		if *showAll || row.Installed || row.HookInstalled {
			rows = append(rows, row)
		}
	}
	if *jsonOut {
		if rows == nil {
			rows = []agentInventory{}
		}
		return emitJSON(rows)
	}
	if len(rows) == 0 {
		fmt.Println("no locally detected agents (use --all to list the supported catalog)")
		return nil
	}
	for _, row := range rows {
		status := "forensic"
		if row.HookInstalled {
			status = "live"
			if row.HookDegraded {
				status = "degraded"
			}
		} else if row.LiveCapture {
			status = "live-capable"
		}
		fmt.Printf("%-18s %-12s verified=%-10s %s\n", row.Agent, status, row.Verification, row.Next)
		if row.HookWarning != "" {
			fmt.Printf("  warning: %s\n", row.HookWarning)
		}
		if row.HookAdvisory != "" {
			fmt.Printf("  advisory: %s\n", row.HookAdvisory)
		}
	}
	return nil
}

// scanAcquiredRoot invokes read-only source adapters against a copied home
// layout. It temporarily re-roots home-relative registry expansion and never
// calls discovery scanners that inspect the analysis host.
func scanAcquiredRoot(root string) ([]contract.Session, []string, error) {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, nil, fmt.Errorf("acquired path %q must be a directory", root)
	}
	oldHome, hadHome := os.LookupEnv("HOME")
	oldProfile, hadProfile := os.LookupEnv("USERPROFILE")
	if err := os.Setenv("HOME", root); err != nil {
		return nil, nil, err
	}
	if err := os.Setenv("USERPROFILE", root); err != nil {
		return nil, nil, err
	}
	defer func() {
		if hadHome {
			_ = os.Setenv("HOME", oldHome)
		} else {
			_ = os.Unsetenv("HOME")
		}
		if hadProfile {
			_ = os.Setenv("USERPROFILE", oldProfile)
		} else {
			_ = os.Unsetenv("USERPROFILE")
		}
	}()
	var sessions []contract.Session
	var warnings []string
	for _, adapter := range adapters {
		if !adapter.Discover() {
			continue
		}
		found, err := adapter.Scan(sources.ScanOpts{
			Attribution: sources.LocalAttribution(adapter.Slug()),
		})
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", adapter.Slug(), err))
			continue
		}
		sessions = append(sessions, found...)
	}
	return sessions, warnings, nil
}

func cmdTimeline(args []string) error {
	fs := flag.NewFlagSet("timeline", flag.ContinueOnError)
	var acquired stringList
	var agents stringList
	fs.Var(&acquired, "path", "acquired home-layout root to inspect (repeatable)")
	fs.Var(&agents, "agent", "limit to source agent slug (repeatable)")
	jsonOut := fs.Bool("json", false, "JSON output")
	format := fs.String("format", "text", "text | json")
	includeInput := fs.Bool("include-input", false, "include redacted input previews in event view")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *format != "text" && *format != "json" {
		return fmt.Errorf("timeline: --format must be text|json")
	}
	var sessions []contract.Session
	var warnings []string
	if len(acquired) == 0 {
		batch, collectWarnings, collectErr := collect(0)
		if collectErr != nil {
			return collectErr
		}
		sessions, warnings = batch.Sessions, collectWarnings
	} else {
		for _, root := range acquired {
			found, rootWarnings, rootErr := scanAcquiredRoot(root)
			if rootErr != nil {
				return rootErr
			}
			sessions = append(sessions, found...)
			warnings = append(warnings, rootWarnings...)
		}
	}
	for _, warning := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", warning)
	}
	if len(agents) > 0 {
		allowed := map[string]bool{}
		for _, a := range agents {
			allowed[a] = true
		}
		filtered := sessions[:0]
		for _, s := range sessions {
			if allowed[s.Attribution.ToolSlug] || allowed[s.Attribution.AgentID] {
				filtered = append(filtered, s)
			}
		}
		sessions = filtered
	}
	// Deduplicate identical sessions across roots while preserving order.
	seen := map[string]bool{}
	unique := make([]contract.Session, 0, len(sessions))
	for _, s := range sessions {
		if seen[s.SessionID] {
			continue
		}
		seen[s.SessionID] = true
		unique = append(unique, s)
	}
	tl := forensic.BuildTimeline(unique, *includeInput)
	if *jsonOut || *format == "json" {
		return emitJSON(tl)
	}
	if len(tl.Sessions) == 0 {
		fmt.Println("no sessions found")
		return nil
	}
	for _, s := range tl.Sessions {
		parent := ""
		if s.ParentSessionID != "" {
			parent = " parent=" + s.ParentSessionID
		}
		fmt.Printf("session %s agent=%s user=%s events=%d%s\n", s.SessionID, s.SourceAgent, s.UserEmail, s.EventCount, parent)
		if s.SubAgentID != "" || s.SessionTreeID != "" {
			fmt.Printf("  lineage tree=%s subagent=%s\n", s.SessionTreeID, s.SubAgentID)
		}
		for _, ev := range s.Events {
			target := ev.TargetHost
			if target == "" {
				target = ev.TargetPath
			}
			if target != "" {
				target = " target=" + target
			}
			ref := ""
			if ev.SourceRef != nil && ev.SourceRef.SourcePath != "" {
				base := filepath.Base(ev.SourceRef.SourcePath)
				ref = " source=" + base
				if ev.SourceRef.RecordIndex != nil {
					ref += fmt.Sprintf("#%d", *ev.SourceRef.RecordIndex)
				}
			}
			fmt.Printf("  %s %-18s tool=%-20s%s%s\n", ev.TS, ev.EventType, ev.ToolName, target, ref)
		}
	}
	return nil
}
