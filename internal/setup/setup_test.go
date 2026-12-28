package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const manifestYAML = `
omp:
  name: ghidra
  config: |
    model: qwen4-35b-a3b-uncensored
    provider: local
  models: |
    providers:
      local:
        base_url: http://ghidra.holmes.nl:8000/v1
policy:
  name: ghidra
  description: Ghidra sandbox policy
  shares:
    - name: work
      source: /tmp/work
      mode: rw
  network:
    - action: allow
      cidr: 0.0.0.0/0
      ports: [80, 443, 8000]
  usb:
    - vendor: "1234"
      product: "abcd"
      port: "1-2"
`

func writeManifest(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseManifest(t *testing.T) {
	path := writeManifest(t, manifestYAML)
	m, err := Parse(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if m.OMP.Name != "ghidra" || m.Policy.Name != "ghidra" {
		t.Fatalf("names = %q/%q", m.OMP.Name, m.Policy.Name)
	}
	if !strings.Contains(m.OMP.Config, "qwen4-35b-a3b-uncensored") {
		t.Fatalf("config = %q", m.OMP.Config)
	}
	preset, err := m.Preset()
	if err != nil {
		t.Fatalf("preset: %v", err)
	}
	if preset.Name != "ghidra" || len(preset.Policy.Network) != 1 || len(preset.Policy.Shares) != 1 {
		t.Fatalf("preset = %+v", preset)
	}
	profile, err := m.Profile()
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	if profile.Name != "ghidra" || !strings.Contains(profile.ModelsConfig, "ghidra.holmes.nl") {
		t.Fatalf("profile = %+v", profile)
	}
	if m.ConfigHash() == "" {
		t.Fatal("empty config hash")
	}
}

func TestParseManifestRejectsUnknownFields(t *testing.T) {
	path := writeManifest(t, "omp:\n  name: x\n  config: a\nbogus: 1\n")
	if _, err := Parse(path); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestValidateRequiresNamesAndConfig(t *testing.T) {
	for name, body := range map[string]string{
		"no omp name":  "omp:\n  config: a\npolicy:\n  name: p\n",
		"no config":    "omp:\n  name: x\npolicy:\n  name: p\n",
		"no policy":    "omp:\n  name: x\n  config: a\n",
		"empty policy": "omp:\n  name: x\n  config: a\npolicy:\n  name: ''\n",
	} {
		path := writeManifest(t, body)
		if _, err := Parse(path); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
}

func TestValidateRejectsBadPolicy(t *testing.T) {
	path := writeManifest(t, `
omp:
  name: x
  config: a
policy:
  name: p
  network:
    - action: allow
      host: example.com
      ports: [70000]
`)
	if _, err := Parse(path); err == nil {
		t.Fatal("invalid port accepted")
	}
}

func TestConfigHashStableAndDistinct(t *testing.T) {
	a, err := Parse(writeManifest(t, manifestYAML))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse(writeManifest(t, strings.Replace(manifestYAML, "model: qwen4-35b-a3b-uncensored", "model: qwen4-36b-a3b-uncensored", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if a.ConfigHash() == b.ConfigHash() {
		t.Fatal("hash unchanged with different config")
	}
	again, err := Parse(writeManifest(t, manifestYAML))
	if err != nil {
		t.Fatal(err)
	}
	if a.ConfigHash() != again.ConfigHash() {
		t.Fatal("hash unstable for identical content")
	}
}

func TestParseMissingFile(t *testing.T) {
	if _, err := Parse(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing file accepted")
	}
}
