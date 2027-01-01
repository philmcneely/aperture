package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/aperture-security/aperture/sensor/hooksinstall"
	"github.com/aperture-security/aperture/sensor/localauth"
)

func cmdHooks(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("hooks: install|uninstall|status [--tool %s|all]", hooksinstall.AdapterIDs())
	}
	action := args[0]
	if action != "install" && action != "uninstall" && action != "status" {
		return fmt.Errorf("hooks: unknown subcommand %q", action)
	}
	fs := flag.NewFlagSet("hooks", flag.ContinueOnError)
	home, _ := os.UserHomeDir()
	tool := fs.String("tool", "claude", "adapter id or all ("+hooksinstall.AdapterIDs()+")")
	scopeFlag := fs.String("scope", "user", "user | managed")
	settings := fs.String("settings", "", "explicit config file/directory (for staging or tests)")
	dryRun := fs.Bool("dry-run", false, "show planned changes without writing")
	jsonOut := fs.Bool("json", false, "JSON output")
	tokenFile := fs.String("token-file", localauth.ResolvePath(home), "local auth token file (mode 0600)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	scope := hooksinstall.Scope(*scopeFlag)
	if scope != hooksinstall.ScopeUser && scope != hooksinstall.ScopeManaged {
		return fmt.Errorf("hooks: --scope must be user|managed")
	}
	if *settings != "" && *tool == "all" {
		return fmt.Errorf("hooks: --settings requires a single --tool target")
	}

	var adapters []hooksinstall.Adapter
	if *tool == "all" {
		for _, a := range hooksinstall.AllAdapters() {
			if hooksinstall.SupportsScope(a.Info(), scope) {
				adapters = append(adapters, a)
			}
		}
		if len(adapters) == 0 {
			return fmt.Errorf("hooks: no adapters support scope %s", scope)
		}
	} else {
		a, ok := hooksinstall.LookupAdapter(*tool)
		if !ok {
			return fmt.Errorf("hooks: unknown tool %q (available: %s|all)", *tool, hooksinstall.AdapterIDs())
		}
		adapters = []hooksinstall.Adapter{a}
	}

	endpoint := os.Getenv("APERTURE_ENFORCE_ENDPOINT")
	if endpoint == "" {
		endpoint = "http://127.0.0.1:8790"
	}
	opts := hooksinstall.InstallOptions{
		Endpoint: endpoint, TokenFile: *tokenFile, Scope: scope,
		SettingsPath: *settings, DryRun: *dryRun,
	}

	if action == "install" && !*dryRun {
		if legacy := strings.TrimSpace(os.Getenv("APERTURE_ENFORCE_TOKEN")); legacy != "" {
			if err := localauth.Write(*tokenFile, legacy); err != nil {
				return err
			}
			if !*jsonOut {
				fmt.Println("note: APERTURE_ENFORCE_TOKEN migrated to the local token file; prefer the file directly")
			}
		} else if _, err := localauth.Ensure(*tokenFile); err != nil {
			return err
		}
	}

	type output struct {
		Changes  []hooksinstall.Change `json:"changes,omitempty"`
		Statuses []hooksinstall.Status `json:"statuses,omitempty"`
		DryRun   bool                  `json:"dryRun"`
	}
	var result output
	result.DryRun = *dryRun
	for _, adapter := range adapters {
		info := adapter.Info()
		switch action {
		case "install":
			change, err := adapter.Install(home, opts)
			if err != nil {
				return err
			}
			result.Changes = append(result.Changes, change)
			if !*jsonOut {
				verb := "installed"
				if change.DryRun {
					verb = "would install"
				} else if !change.Changed {
					verb = "already installed"
				}
				fmt.Printf("%s: %s -> %s (%s)\n", verb, info.ID, change.Path, strings.Join(info.Events, ","))
				for _, note := range info.Notes {
					fmt.Printf("  note: %s\n", note)
				}
				for _, advisory := range hooksinstall.FailureModeAdvisories(info) {
					fmt.Printf("  advisory: %s\n", advisory)
				}
			}
		case "uninstall":
			change, err := adapter.Uninstall(home, opts)
			if err != nil {
				return err
			}
			result.Changes = append(result.Changes, change)
			if !*jsonOut {
				verb := "removed"
				if change.DryRun {
					verb = "would remove"
				} else if !change.Changed {
					verb = "not installed"
				}
				fmt.Printf("%s: %s -> %s\n", verb, info.ID, change.Path)
			}
		case "status":
			status, err := adapter.Status(home, opts)
			if err != nil {
				return err
			}
			result.Statuses = append(result.Statuses, status)
			if !*jsonOut {
				state := "not installed"
				if status.Installed {
					state = "installed"
					if status.Degraded {
						state = "degraded"
					}
				}
				fmt.Printf("%-10s %-13s %s\n", info.ID, state, status.Path)
				for _, warning := range status.Warnings {
					fmt.Printf("  warning: %s\n", warning)
				}
				for _, advisory := range status.Advisories {
					fmt.Printf("  advisory: %s\n", advisory)
				}
			}
		}
	}
	if *jsonOut {
		return emitJSON(result)
	}
	return nil
}
