package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"omp-sandbox/internal/paths"
	"omp-sandbox/internal/policy"
)

func TestCustomPresetsPersistAndListWithBuiltins(t *testing.T) {
	root := t.TempDir()
	presets, err := ListPresets(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(presets) != len(policy.BuiltinPresets()) {
		t.Fatalf("fresh presets = %d, want builtins only", len(presets))
	}

	custom := policy.Preset{
		Name:        "Team_Web",
		Description: "Restricted web access",
		Policy: policy.Policy{
			Network: []policy.NetworkRule{
				{Action: policy.NetworkAllow, Host: "*.example.com", Ports: []int{443, 80}},
				{Action: policy.NetworkDeny, Host: "bad.example.com", Ports: []int{443}},
			},
		},
	}
	if _, err := SaveCustomPreset(root, custom); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(paths.PresetsPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("presets.json mode = %o, want 600", fi.Mode().Perm())
	}
	presets, err = ListPresets(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(presets) != len(policy.BuiltinPresets())+1 {
		t.Fatalf("presets after save = %d", len(presets))
	}
	last := presets[len(presets)-1]
	if last.Name != "team_web" || last.Builtin || !strings.Contains(last.Policy.Network[0].Host, "example.com") {
		t.Fatalf("custom preset = %+v", last)
	}
	if last.Policy.Generation != 0 {
		t.Fatalf("custom preset generation = %d, want 0", last.Policy.Generation)
	}
	for _, p := range presets[:len(policy.BuiltinPresets())] {
		if !p.Builtin {
			t.Fatalf("expected built-in preset first, got %+v", p)
		}
	}

	if _, err := SaveCustomPreset(root, custom); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate custom preset error = %v", err)
	}
	if _, err := SaveCustomPreset(root, policy.Preset{Name: "web", Policy: policy.Empty()}); err == nil {
		t.Fatal("custom preset overriding a built-in was accepted")
	}
	if _, err := DeleteCustomPreset(root, "web"); err == nil {
		t.Fatal("built-in preset deletion was accepted")
	}
	if _, err := DeleteCustomPreset(root, "team_web"); err != nil {
		t.Fatal(err)
	}
	presets, err = ListPresets(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(presets) != len(policy.BuiltinPresets()) {
		t.Fatalf("presets after delete = %d", len(presets))
	}
	if _, err := DeleteCustomPreset(root, "team_web"); err == nil {
		t.Fatal("deleting missing custom preset succeeded")
	}
}

func TestMalformedPresetsFileFailsListAndSave(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(paths.PresetsPath(root), []byte(`{"version":1,"presets":[{"name":"bad space"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	presets, err := ListPresets(root)
	if err == nil {
		t.Fatal("malformed preset file was accepted")
	}
	if len(presets) != len(policy.BuiltinPresets()) {
		t.Fatal("built-in presets should remain available on load error")
	}
	if _, err := SaveCustomPreset(root, policy.Preset{Name: "fine", Policy: policy.Empty()}); err == nil {
		t.Fatal("save succeeded over malformed presets file")
	}
}

func TestPrepareInitialPolicy(t *testing.T) {
	dir := t.TempDir()
	preset, err := policy.NormalizePreset(policy.Preset{
		Name: "seeded",
		Policy: policy.Policy{
			Shares:  []policy.Share{{Name: "work", Source: dir, Mode: policy.RW}},
			Network: []policy.NetworkRule{{Action: policy.NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{443}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := prepareInitialPolicy(preset.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if initial.Generation != 1 || len(initial.Shares) != 1 || initial.Shares[0].Source != filepath.Clean(dir) {
		t.Fatalf("initial policy = %+v", initial)
	}
	if initial.Network[0].CIDR != "0.0.0.0/0" {
		t.Fatalf("initial network policy = %+v", initial.Network)
	}
	if _, err := prepareInitialPolicy(policy.Policy{Shares: []policy.Share{{Name: "gone", Source: filepath.Join(dir, "missing"), Mode: policy.RO}}}); err == nil {
		t.Fatal("initial policy accepted a missing share directory")
	}
}
