package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"ompbox/internal/paths"
	"ompbox/internal/setup"
	"ompbox/internal/store"
)

// setupCommand implements `ompbox setup [-f|--force] MANIFEST`:
//  1. Build (or reuse) the guest image with the manifest's OMP config/models.
//  2. Install the manifest policy as a custom preset (overwrite by name).
//  3. Save the manifest OMP config/models as an OMP profile (overwrite by name).
//
// Image builds are skipped when the image manifest's omp_config_sha256 matches
// the manifest content hash, so re-running setup after a policy-only edit is
// cheap. Instance creation stays a separate step (TUI `n` / future create).
func setupCommand(args []string) error {
	force := false
	manifestPath := ""
	for _, a := range args {
		switch a {
		case "-f", "--force":
			force = true
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("unknown setup flag %q (try ompbox help)", a)
			}
			if manifestPath != "" {
				return errors.New("setup takes exactly one manifest path")
			}
			manifestPath = a
		}
	}
	if manifestPath == "" {
		return errors.New("usage: ompbox setup [-f|--force] MANIFEST.yaml")
	}
	dataRoot := paths.DataRoot()
	m, err := setup.Parse(manifestPath)
	if err != nil {
		return err
	}
	if err := buildImageForSetup(dataRoot, m); err != nil {
		return err
	}
	if err := installPresetForSetup(dataRoot, m, force); err != nil {
		return err
	}
	if err := installProfileForSetup(dataRoot, m, force); err != nil {
		return err
	}
	fmt.Printf("setup complete: image=%s preset=%s omp-profile=%s\n",
		paths.GuestImage(dataRoot), m.Policy.Name, m.OMP.Name)
	return nil
}

// buildImageForSetup runs scripts/build-image.sh with the manifest's OMP
// config/models, skipping the build when the recorded content hash matches.
func buildImageForSetup(dataRoot string, m setup.Manifest) error {
	hash := m.ConfigHash()
	if existing, err := imageConfigHash(dataRoot); err == nil && existing == hash {
		fmt.Printf("image unchanged (omp config hash %s); skipping build\n", hash[:12])
		return nil
	}
	repoRoot, err := repoRootForSetup()
	if err != nil {
		return err
	}
	script := filepath.Join(repoRoot, "scripts", "build-image.sh")
	if _, err := os.Stat(script); err != nil {
		return fmt.Errorf("build-image script: %w", err)
	}
	tmp, err := os.MkdirTemp("", "ompbox-setup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	configPath := filepath.Join(tmp, "omp-config.yml")
	modelsPath := filepath.Join(tmp, "omp-models.yml")
	if err := os.WriteFile(configPath, []byte(m.OMP.Config), 0o600); err != nil {
		return err
	}
	args := []string{script, "--omp-config", configPath, "--config-hash", hash}
	if strings.TrimSpace(m.OMP.Models) != "" {
		if err := os.WriteFile(modelsPath, []byte(m.OMP.Models), 0o600); err != nil {
			return err
		}
		args = append(args, "--models-config", modelsPath)
	}
	cmd := exec.Command("bash", args...)
	cmd.Env = append(os.Environ(), "OMPBOX_DATA_ROOT="+dataRoot)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build image: %w", err)
	}
	return nil
}

// imageConfigHash reads omp_config_sha256 from the image manifest.
func imageConfigHash(dataRoot string) (string, error) {
	b, err := os.ReadFile(paths.ImageManifest(dataRoot))
	if err != nil {
		return "", err
	}
	var manifest struct {
		OMPConfigSHA256 string `json:"omp_config_sha256"`
	}
	if err := json.Unmarshal(b, &manifest); err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(manifest.OMPConfigSHA256)), nil
}

// repoRootForSetup locates the repository root containing scripts/build-image.sh
// from the executable path or the working directory.
func repoRootForSetup() (string, error) {
	if exe, err := os.Executable(); err == nil {
		if dir := findBuildImageRoot(filepath.Dir(exe)); dir != "" {
			return dir, nil
		}
	}
	if wd, err := os.Getwd(); err == nil {
		if dir := findBuildImageRoot(wd); dir != "" {
			return dir, nil
		}
	}
	return "", errors.New("scripts/build-image.sh not found; run setup from the repository or install ompbox beside it")
}

// findBuildImageRoot walks up from dir looking for scripts/build-image.sh.
func findBuildImageRoot(dir string) string {
	for range 6 {
		if _, err := os.Stat(filepath.Join(dir, "scripts", "build-image.sh")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

// installPresetForSetup installs the manifest policy as a custom preset,
// overwriting an existing custom preset of the same name when force is set.
func installPresetForSetup(dataRoot string, m setup.Manifest, force bool) error {
	preset, err := m.Preset()
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	existing, err := store.LoadCustomPresets(dataRoot)
	if err != nil {
		return err
	}
	for _, p := range existing {
		if p.Name == preset.Name {
			if !force {
				return fmt.Errorf("preset %q already exists; use --force to overwrite", preset.Name)
			}
			if _, err := store.DeleteCustomPreset(dataRoot, preset.Name); err != nil {
				return err
			}
			break
		}
	}
	if _, err := store.SaveCustomPreset(dataRoot, preset); err != nil {
		return fmt.Errorf("preset %q: %w", preset.Name, err)
	}
	fmt.Printf("preset %q installed\n", preset.Name)
	return nil
}

// installProfileForSetup saves the manifest OMP config/models as an OMP
// profile, overwriting an existing profile of the same name when force is set.
func installProfileForSetup(dataRoot string, m setup.Manifest, force bool) error {
	profile, err := m.Profile()
	if err != nil {
		return fmt.Errorf("omp: %w", err)
	}
	existing, err := store.LoadOMPProfiles(dataRoot)
	if err != nil {
		return err
	}
	for _, p := range existing {
		if p.Name == profile.Name {
			if !force {
				return fmt.Errorf("OMP profile %q already exists; use --force to overwrite", profile.Name)
			}
			if _, err := store.DeleteOMPProfile(dataRoot, profile.Name); err != nil {
				return err
			}
			break
		}
	}
	if _, err := store.SaveOMPProfile(dataRoot, profile); err != nil {
		return fmt.Errorf("OMP profile %q: %w", profile.Name, err)
	}
	fmt.Printf("OMP profile %q saved\n", profile.Name)
	return nil
}
