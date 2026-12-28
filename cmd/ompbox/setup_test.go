package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ompbox/internal/setup"
	"ompbox/internal/store"
)

func writeSetupManifest(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const setupManifest = `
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
`

func TestInstallPresetAndProfileWithoutForce(t *testing.T) {
	root := t.TempDir()
	m, err := setup.Parse(writeSetupManifest(t, setupManifest))
	if err != nil {
		t.Fatal(err)
	}
	if err := installPresetForSetup(root, m, false); err != nil {
		t.Fatalf("preset: %v", err)
	}
	if err := installProfileForSetup(root, m, false); err != nil {
		t.Fatalf("profile: %v", err)
	}
	// Second run without --force must fail on both duplicates.
	if err := installPresetForSetup(root, m, false); err == nil {
		t.Fatal("duplicate preset accepted without force")
	}
	if err := installProfileForSetup(root, m, false); err == nil {
		t.Fatal("duplicate profile accepted without force")
	}
	// With --force, overwrite succeeds and content is replaced.
	changed := strings.Replace(setupManifest, "model: qwen4", "model: qwen5", 1)
	m2, err := setup.Parse(writeSetupManifest(t, changed))
	if err != nil {
		t.Fatal(err)
	}
	if err := installPresetForSetup(root, m2, true); err != nil {
		t.Fatalf("force preset: %v", err)
	}
	if err := installProfileForSetup(root, m2, true); err != nil {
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
}

func TestInstallPresetRejectsBuiltinName(t *testing.T) {
	root := t.TempDir()
	body := strings.Replace(setupManifest, "policy:\n  name: ghidra", "policy:\n  name: web", 1)
	m, err := setup.Parse(writeSetupManifest(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if err := installPresetForSetup(root, m, false); err == nil {
		t.Fatal("builtin-name preset accepted")
	}
}

func TestImageConfigHashRoundTrip(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Dir(paths_ImageManifest(root)), 0o700); err != nil {
		t.Fatal(err)
	}
	m, err := setup.Parse(writeSetupManifest(t, setupManifest))
	if err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{"omp_config_sha256": strings.ToUpper(m.ConfigHash())}
	b, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths_ImageManifest(root), b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := imageConfigHash(root)
	if err != nil {
		t.Fatal(err)
	}
	if got != m.ConfigHash() {
		t.Fatalf("hash = %q want %q", got, m.ConfigHash())
	}
}

func TestImageConfigHashMissing(t *testing.T) {
	if _, err := imageConfigHash(t.TempDir()); err == nil {
		t.Fatal("missing manifest accepted")
	}
}

func paths_ImageManifest(root string) string {
	return filepath.Join(root, "images", "manifest.json")
}
