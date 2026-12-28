package capabilities_test

import (
	"testing"

	"github.com/aperture-security/aperture/sensor/capabilities"
	"github.com/aperture-security/aperture/sensor/hooksinstall"
	"github.com/aperture-security/aperture/sensor/paths"
)

func TestRegistryReferencesRegisteredBundlesAndHookAdapters(t *testing.T) {
	adapters := map[string]hooksinstall.AdapterInfo{}
	for _, adapter := range hooksinstall.AllAdapters() {
		info := adapter.Info()
		if info.ID == "" || info.Name == "" || len(info.Events) == 0 || len(info.Scopes) == 0 {
			t.Fatalf("invalid hook adapter info: %+v", info)
		}
		if _, exists := adapters[info.ID]; exists {
			t.Fatalf("duplicate hook adapter id %q", info.ID)
		}
		adapters[info.ID] = info
	}

	for _, s := range capabilities.All() {
		for _, slug := range s.PathBundles {
			if paths.Find(slug) == nil {
				t.Fatalf("%s references unknown path bundle %q", s.Agent, slug)
			}
		}
		if s.LiveCapture || s.PreAction {
			if s.HookAdapter == "" {
				t.Fatalf("%s declares live/pre-action without a hook adapter", s.Agent)
			}
			info, ok := adapters[s.HookAdapter]
			if !ok {
				t.Fatalf("%s references unknown hook adapter %q", s.Agent, s.HookAdapter)
			}
			found := false
			for _, agent := range info.Agents {
				if agent == s.Agent {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s not listed in hook adapter %q agents %v", s.Agent, s.HookAdapter, info.Agents)
			}
		} else if s.HookAdapter != "" {
			t.Fatalf("%s declares hook adapter %q without live/pre-action", s.Agent, s.HookAdapter)
		}
		if s.PreAction {
			if s.Enforcement != capabilities.EnforcementTrustGated {
				t.Fatalf("%s pre-action must be trust-gated, got %q", s.Agent, s.Enforcement)
			}
			if len(s.TrustGates) == 0 {
				t.Fatalf("%s pre-action must declare trust gates", s.Agent)
			}
		}
		if s.Managed && !s.LiveCapture {
			t.Fatalf("%s managed scope requires live capture", s.Agent)
		}
		for _, feature := range s.Unsupported {
			if feature == "live" && (s.LiveCapture || s.PreAction || s.HookAdapter != "") {
				t.Fatalf("%s declares live unsupported but also claims live/pre-action/hook", s.Agent)
			}
		}
	}
}
