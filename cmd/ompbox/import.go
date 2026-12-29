package main

import (
	"errors"
	"fmt"
	"strings"

	"ompbox/internal/paths"
	"ompbox/internal/setup"
	"ompbox/internal/store"
)

// importCommand implements `ompbox import [-f|--force] MANIFEST`.
// It imports the manifest's policy as a custom preset and its OMP config/models
// as an OMP profile. The guest image is independent and is not rebuilt.
func importCommand(args []string) error {
	force := false
	manifestPath := ""
	for _, a := range args {
		switch a {
		case "-f", "--force":
			force = true
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("unknown import flag %q (try ompbox help)", a)
			}
			if manifestPath != "" {
				return errors.New("import takes exactly one manifest path")
			}
			manifestPath = a
		}
	}
	if manifestPath == "" {
		return errors.New("usage: ompbox import [-f|--force] MANIFEST.yaml")
	}
	dataRoot := paths.DataRoot()
	m, err := setup.Parse(manifestPath)
	if err != nil {
		return err
	}
	if err := installPresetForImport(dataRoot, m, force); err != nil {
		return err
	}
	if err := installProfileForImport(dataRoot, m, force); err != nil {
		return err
	}
	fmt.Printf("import complete: preset=%s omp-profile=%s\n", m.Policy.Name, m.OMP.Name)
	return nil
}

// installPresetForImport installs the manifest policy as a custom preset,
// overwriting an existing custom preset of the same name when force is set.
func installPresetForImport(dataRoot string, m setup.Manifest, force bool) error {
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
	fmt.Printf("preset %q imported\n", preset.Name)
	return nil
}

// installProfileForImport saves the manifest OMP config/models as an OMP
// profile, overwriting an existing profile of the same name when force is set.
func installProfileForImport(dataRoot string, m setup.Manifest, force bool) error {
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
	fmt.Printf("OMP profile %q imported\n", profile.Name)
	return nil
}
