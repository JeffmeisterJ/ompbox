package store

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ompbox/internal/paths"
)

func TestOMPProfilesPersistGetExportDelete(t *testing.T) {
	root := t.TempDir()
	profiles, err := LoadOMPProfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 0 {
		t.Fatalf("fresh OMP profiles = %+v, want empty", profiles)
	}

	saved, err := SaveOMPProfile(root, OMPProfile{
		Name:           "Team_Config",
		Description:    "  work   servers  ",
		Config:         "model: test\n",
		ModelsConfig:   "providers:\n  test: {}\n",
		SourceInstance: "sandbox",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(saved) != 1 || saved[0].Name != "team_config" || saved[0].Description != "work servers" {
		t.Fatalf("saved OMP profiles = %+v", saved)
	}
	if saved[0].Config != "model: test\n" || saved[0].ModelsConfig != "providers:\n  test: {}\n" || saved[0].SourceInstance != "sandbox" || saved[0].CreatedAt.IsZero() {
		t.Fatalf("saved OMP profile fields = %+v", saved[0])
	}
	fi, err := os.Stat(paths.OMPProfilesPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("omp-profiles.json mode = %o, want 600", fi.Mode().Perm())
	}

	got, err := GetOMPProfile(root, "TEAM_CONFIG")
	if err != nil {
		t.Fatal(err)
	}
	if got.Config != "model: test\n" {
		t.Fatalf("GetOMPProfile config = %q", got.Config)
	}
	if _, err := SaveOMPProfile(root, OMPProfile{Name: "team_config", Config: "x"}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate OMP profile error = %v", err)
	}
	if _, err := SaveOMPProfile(root, OMPProfile{Name: "bad name", Config: "x"}); err == nil {
		t.Fatal("invalid OMP profile name accepted")
	}
	if _, err := SaveOMPProfile(root, OMPProfile{Name: "ok", Config: strings.Repeat("x", MaxOMPConfigBytes+1)}); err == nil {
		t.Fatal("oversized OMP config accepted")
	}

	exportPath := filepath.Join(t.TempDir(), "nested", "config.yml")
	if err := ExportOMPProfile(exportPath, got); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "model: test\n" {
		t.Fatalf("exported OMP config = %q", string(b))
	}
	fi, err = os.Stat(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("exported OMP config mode = %o, want 600", fi.Mode().Perm())
	}
	modelsPath := filepath.Join(t.TempDir(), "models.yml")
	if err := ExportOMPModels(modelsPath, got); err != nil {
		t.Fatal(err)
	}
	mb, err := os.ReadFile(modelsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(mb) != "providers:\n  test: {}\n" {
		t.Fatalf("exported OMP models config = %q", string(mb))
	}

	remaining, err := DeleteOMPProfile(root, "team_config")
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Fatalf("remaining OMP profiles = %+v", remaining)
	}
	if _, err := GetOMPProfile(root, "team_config"); err == nil {
		t.Fatal("deleted OMP profile still found")
	}
	if _, err := DeleteOMPProfile(root, "team_config"); err == nil {
		t.Fatal("deleting missing OMP profile succeeded")
	}
}

func TestMalformedOMPProfilesFileFailsLoadAndSave(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(paths.OMPProfilesPath(root), []byte(`{"version":1,"profiles":[{"name":"bad space","config":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOMPProfiles(root); err == nil {
		t.Fatal("malformed OMP profiles file was accepted")
	}
	if _, err := SaveOMPProfile(root, OMPProfile{Name: "fine", Config: "x"}); err == nil {
		t.Fatal("save succeeded over malformed OMP profiles file")
	}
}

func TestBuildSeedUserDataEmbedsOMPProfileAndImageDefault(t *testing.T) {
	config := "model: custom\napiKey: secret\n"
	models := "providers:\n  custom:\n    baseUrl: https://example.test/v1\n"
	userData := buildSeedUserData("ssh-ed25519 AAAA test", 1001, 1002, []byte(config), true, []byte(models), true)
	for _, want := range []string{
		"write_files:",
		"encoding: b64",
		base64.StdEncoding.EncodeToString([]byte(config)),
		base64.StdEncoding.EncodeToString([]byte(models)),
		"install -d -m 0700 -o 1001 -g 1002 /home/omp/.omp /home/omp/.omp/agent",
		"chown -R 1001:1002 /home/omp/.omp",
		"/etc/ompbox/omp-config.yml",
		"/etc/ompbox/omp-models.yml",
		"/home/omp/.omp/agent/config.yml",
		"/home/omp/.omp/agent/models.yml",
	} {
		if !strings.Contains(userData, want) {
			t.Fatalf("seed user-data missing %q:\n%s", want, userData)
		}
	}
	withoutProfile := buildSeedUserData("ssh-ed25519 AAAA test", 1001, 1002, nil, false, nil, false)
	if strings.Contains(withoutProfile, "write_files:") {
		t.Fatalf("seed user-data unexpectedly staged config without profile:\n%s", withoutProfile)
	}
	for _, want := range []string{"/etc/ompbox/omp-config.yml", "/etc/ompbox/omp-models.yml"} {
		if !strings.Contains(withoutProfile, want) {
			t.Fatalf("seed user-data does not install image default %q:\n%s", want, withoutProfile)
		}
	}
}
