package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ompbox/internal/policy"
	"ompbox/internal/setup"
	"ompbox/internal/store"
)

func writeImportManifest(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const importManifest = `
omp:
  name: ghidra
  config: |
    model: qwen4
  models: |
    providers:
      local:
        base_url: http://x/v1
policy:
  name: ghidra
  description: test policy
  network:
    - action: allow
      cidr: 0.0.0.0/0
      ports: [443]
  port_forwards:
    - host_port: 18080
      guest_port: 8000
`

func TestInstallPresetAndProfileWithoutForce(t *testing.T) {
	root := t.TempDir()
	m, err := setup.Parse(writeImportManifest(t, importManifest))
	if err != nil {
		t.Fatal(err)
	}
	if err := installPresetForImport(root, m, false); err != nil {
		t.Fatalf("preset: %v", err)
	}
	if err := installProfileForImport(root, m, false); err != nil {
		t.Fatalf("profile: %v", err)
	}
	// Second run without --force must fail on both duplicates.
	if err := installPresetForImport(root, m, false); err == nil {
		t.Fatal("duplicate preset accepted without force")
	}
	if err := installProfileForImport(root, m, false); err == nil {
		t.Fatal("duplicate profile accepted without force")
	}
	// With --force, overwrite succeeds and content is replaced.
	changed := strings.Replace(importManifest, "model: qwen4", "model: qwen5", 1)
	m2, err := setup.Parse(writeImportManifest(t, changed))
	if err != nil {
		t.Fatal(err)
	}
	if err := installPresetForImport(root, m2, true); err != nil {
		t.Fatalf("force preset: %v", err)
	}
	if err := installProfileForImport(root, m2, true); err != nil {
		t.Fatalf("force profile: %v", err)
	}
	profiles, err := store.LoadOMPProfiles(root)
	if err != nil || len(profiles) != 1 || !strings.Contains(profiles[0].Config, "qwen5") {
		t.Fatalf("profiles = %+v err=%v", profiles, err)
	}
	presets, err := store.LoadCustomPresets(root)
	if err != nil || len(presets) != 1 || presets[0].Name != "ghidra" {
		t.Fatalf("presets = %+v err=%v", presets, err)
	}
	if len(presets[0].Policy.PortForwards) != 1 {
		t.Fatalf("port forwards not imported: %+v", presets[0].Policy.PortForwards)
	}
}

func TestInstallPresetRejectsBuiltinName(t *testing.T) {
	root := t.TempDir()
	body := strings.Replace(importManifest, "policy:\n  name: ghidra", "policy:\n  name: web", 1)
	m, err := setup.Parse(writeImportManifest(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if err := installPresetForImport(root, m, false); err == nil {
		t.Fatal("builtin-name preset accepted")
	}
}

func TestImportDoesNotRequireGuestImage(t *testing.T) {
	root := t.TempDir()
	m, err := setup.Parse(writeImportManifest(t, importManifest))
	if err != nil {
		t.Fatal(err)
	}
	if err := installPresetForImport(root, m, false); err != nil {
		t.Fatalf("preset: %v", err)
	}
	if err := installProfileForImport(root, m, false); err != nil {
		t.Fatalf("profile: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "images", "guest.qcow2")); !os.IsNotExist(err) {
		t.Fatalf("import created guest image or unexpected stat error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "images", "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("import created image manifest or unexpected stat error: %v", err)
	}
}

func TestImportRejectsMalformedForward(t *testing.T) {
	body := strings.Replace(importManifest, "host_port: 18080", "host_port: 70000", 1)
	if _, err := setup.Parse(writeImportManifest(t, body)); err == nil {
		t.Fatal("invalid port forward accepted")
	}
}

func TestImportManifestPolicyMatchesNormalizedPolicy(t *testing.T) {
	m, err := setup.Parse(writeImportManifest(t, importManifest))
	if err != nil {
		t.Fatal(err)
	}
	preset, err := m.Preset()
	if err != nil {
		t.Fatal(err)
	}
	if preset.Policy.Version != policy.PolicyVersion {
		t.Fatalf("policy version = %d", preset.Policy.Version)
	}
}
