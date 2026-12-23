package policy

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func presetByName(presets []Preset, name string) (Preset, bool) {
	for _, p := range presets {
		if p.Name == name {
			return p, true
		}
	}
	return Preset{}, false
}

func TestBuiltinPresetsAreValidAndSelfContained(t *testing.T) {
	presets := BuiltinPresets()
	if len(presets) < 4 {
		t.Fatalf("expected built-in presets, got %d", len(presets))
	}
	seen := map[string]bool{}
	for _, p := range presets {
		if !p.Builtin {
			t.Errorf("built-in preset %q missing Builtin flag", p.Name)
		}
		if seen[p.Name] {
			t.Errorf("duplicate built-in preset %q", p.Name)
		}
		seen[p.Name] = true
		if len(p.Policy.Shares) != 0 || len(p.Policy.USB) != 0 {
			t.Errorf("built-in preset %q should not contain host paths or USB rules", p.Name)
		}
		if p.Policy.Generation != 0 {
			t.Errorf("built-in preset %q generation = %d, want 0", p.Name, p.Policy.Generation)
		}
		if _, err := NormalizePreset(p); err != nil {
			t.Errorf("built-in preset %q invalid: %v", p.Name, err)
		}
	}
	for _, name := range []string{"offline", "web", "web-public", "dev"} {
		if !seen[name] {
			t.Errorf("missing built-in preset %q", name)
		}
	}

	offline, _ := presetByName(presets, "offline")
	if len(offline.Policy.Network) != 0 || len(offline.Policy.Shares) != 0 || len(offline.Policy.USB) != 0 {
		t.Fatalf("offline preset must deny everything: %+v", offline.Policy)
	}
	web, _ := presetByName(presets, "web")
	if !DestinationAllowed(web.Policy, "example.com", netip.MustParseAddr("93.184.216.34"), 443) {
		t.Fatal("web preset should allow HTTPS")
	}
	if DestinationAllowed(web.Policy, "example.com", netip.MustParseAddr("93.184.216.34"), 22) {
		t.Fatal("web preset should deny SSH")
	}
	public, _ := presetByName(presets, "web-public")
	if !DestinationAllowed(public.Policy, "example.com", netip.MustParseAddr("93.184.216.34"), 443) {
		t.Fatal("web-public preset should allow public HTTPS")
	}
	if DestinationAllowed(public.Policy, "private.example", netip.MustParseAddr("172.16.44.107"), 443) {
		t.Fatal("web-public preset should deny private HTTPS")
	}
}

func TestBuiltinPresetsReturnCopies(t *testing.T) {
	a := BuiltinPresets()
	b := BuiltinPresets()
	for i := range a {
		if len(a[i].Policy.Network) > 0 && len(a[i].Policy.Network[0].Ports) > 0 {
			a[i].Policy.Network[0].Ports[0] = 1
		}
		if len(a[i].Policy.Network) > 0 {
			a[i].Policy.Network[0].Host = "mutated.example"
		}
	}
	for i := range a {
		if len(a[i].Policy.Network) > 0 && len(b[i].Policy.Network) > 0 {
			if b[i].Policy.Network[0].Host == "mutated.example" || b[i].Policy.Network[0].Ports[0] == 1 {
				t.Fatalf("built-in preset %q shares mutable state", b[i].Name)
			}
		}
	}
}

func TestNormalizePreset(t *testing.T) {
	p, err := NormalizePreset(Preset{
		Name:        "  My_Preset  ",
		Description: "  line one\n\tline   two  ",
		Policy: Policy{
			Generation: 99,
			Network: []NetworkRule{
				{Action: NetworkAllow, Host: "Example.COM.", Ports: []int{443, 80, 443}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "my_preset" {
		t.Fatalf("name = %q", p.Name)
	}
	if p.Description != "line one line two" {
		t.Fatalf("description = %q", p.Description)
	}
	if p.Policy.Generation != 0 || len(p.Policy.Network) != 1 || p.Policy.Network[0].Host != "example.com" {
		t.Fatalf("normalized preset policy = %+v", p.Policy)
	}
	if p.Builtin {
		t.Fatal("NormalizePreset must not make a preset built-in")
	}
	for _, name := range []string{"", "has space", "-bad", strings.Repeat("a", MaxPresetName+1)} {
		if _, err := NormalizePreset(Preset{Name: name, Policy: Empty()}); err == nil {
			t.Errorf("invalid preset name %q accepted", name)
		}
	}
	upper, err := NormalizePreset(Preset{Name: "UPPER", Policy: Empty()})
	if err != nil || upper.Name != "upper" {
		t.Fatalf("uppercase preset name normalization = %+v err=%v", upper, err)
	}
	if _, err := NormalizePreset(Preset{Name: "ok", Description: strings.Repeat("x", MaxPresetDesc+1), Policy: Empty()}); err == nil {
		t.Fatal("oversized preset description accepted")
	}
}

func TestPreparePolicyForApplyAndReplace(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	desired := Policy{
		Shares:  []Share{{Name: "work", Source: link, Mode: RW}},
		Network: []NetworkRule{{Action: NetworkAllow, Host: "example.com", Ports: []int{443}}},
	}
	prepared, err := PreparePolicyForApply(desired)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Generation != 0 || prepared.Shares[0].Source != realDir {
		t.Fatalf("prepared policy = %+v", prepared)
	}

	current := Empty()
	current.Generation = 7
	next, changed, err := ReplacePolicy(current, prepared)
	if err != nil || !changed {
		t.Fatalf("ReplacePolicy change: changed=%v err=%v", changed, err)
	}
	if next.Generation != 8 || len(next.Shares) != 1 || len(next.Network) != 1 {
		t.Fatalf("replacement policy = %+v", next)
	}
	same, changed, err := ReplacePolicy(next, prepared)
	if err != nil || changed || same.Generation != next.Generation {
		t.Fatalf("ReplacePolicy no-op: changed=%v gen=%d err=%v", changed, same.Generation, err)
	}

	missing := Policy{Shares: []Share{{Name: "gone", Source: filepath.Join(root, "missing"), Mode: RO}}}
	if _, err := PreparePolicyForApply(missing); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("missing share directory error = %v", err)
	}
	if _, _, err := ReplacePolicy(current, missing); err == nil {
		t.Fatal("ReplacePolicy accepted missing share directory")
	}
	if current.Generation != 7 {
		t.Fatal("failed replacement mutated current policy")
	}
}
