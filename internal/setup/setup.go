// Package setup loads the shippable YAML manifest used by `ompbox setup`:
// guest OMP config/models content plus a security policy preset, all from one
// file. The manifest is a project artifact; setup derives the image build,
// preset, and OMP profile from it.
package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
	"ompbox/internal/policy"
	"ompbox/internal/store"
)

// Manifest is the parsed ompbox setup file. OMP config/models content and the
// policy preset are embedded; image build flags are not part of the manifest
// (they come from build-image.sh environment overrides).
type Manifest struct {
	OMP    OMPSection `yaml:"omp"`
	Policy PolicySec  `yaml:"policy"`
}

type OMPSection struct {
	Name   string `yaml:"name"`
	Config string `yaml:"config"`
	Models string `yaml:"models"`
}

type PolicySec struct {
	Name        string               `yaml:"name"`
	Description string               `yaml:"description"`
	Shares      []policy.Share       `yaml:"shares"`
	Network     []policy.NetworkRule `yaml:"network"`
	USB         []policy.USBRule     `yaml:"usb"`
}

// Parse reads and validates a manifest file.
func Parse(path string) (Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Manifest{}, fmt.Errorf("manifest %s: %w", path, err)
		}
		return Manifest{}, fmt.Errorf("manifest %s: %w", path, err)
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, fmt.Errorf("manifest %s: %w", path, err)
	}
	return m, nil
}

// Validate checks names, sections, and policy/preset normalization.
func (m Manifest) Validate() error {
	if strings.TrimSpace(m.OMP.Name) == "" {
		return errors.New("omp.name is required")
	}
	if strings.TrimSpace(m.OMP.Config) == "" {
		return errors.New("omp.config is required")
	}
	if strings.TrimSpace(m.Policy.Name) == "" {
		return errors.New("policy.name is required")
	}
	if _, err := m.Preset(); err != nil {
		return err
	}
	if _, err := m.Profile(); err != nil {
		return err
	}
	return nil
}

// Preset returns the normalized policy preset for the manifest.
func (m Manifest) Preset() (policy.Preset, error) {
	p := policy.Preset{
		Name:        m.Policy.Name,
		Description: m.Policy.Description,
		Policy: policy.Policy{
			Version: policy.PolicyVersion,
			Shares:  m.Policy.Shares,
			Network: m.Policy.Network,
			USB:     m.Policy.USB,
		},
	}
	return policy.NormalizePreset(p)
}

// Profile returns the normalized OMP profile for the manifest.
func (m Manifest) Profile() (store.OMPProfile, error) {
	p := store.OMPProfile{
		Name:         m.OMP.Name,
		Config:       m.OMP.Config,
		ModelsConfig: m.OMP.Models,
	}
	return store.NormalizeOMPProfile(p)
}

// ConfigHash returns the SHA256 of the staged OMP config and models content.
// Setup records it in the image manifest and skips rebuilds when unchanged.
func (m Manifest) ConfigHash() string {
	h := sha256.New()
	h.Write([]byte(m.OMP.Config))
	h.Write([]byte{0})
	h.Write([]byte(m.OMP.Models))
	return hex.EncodeToString(h.Sum(nil))
}

// Build derives a manifest from saved state: an OMP profile plus a custom
// preset. The policy is embedded verbatim (IDs and generation included) so
// the file round-trips through Parse unchanged.
func Build(profile store.OMPProfile, preset policy.Preset) Manifest {
	return Manifest{
		OMP: OMPSection{
			Name:   profile.Name,
			Config: profile.Config,
			Models: profile.ModelsConfig,
		},
		Policy: PolicySec{
			Name:        preset.Name,
			Description: preset.Description,
			Shares:      preset.Policy.Shares,
			Network:     preset.Policy.Network,
			USB:         preset.Policy.USB,
		},
	}
}

// Write renders the manifest as YAML and writes it atomically to path.
func Write(path string, m Manifest) error {
	b, err := yaml.Marshal(m)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
