package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"omp-sandbox/internal/paths"
	"omp-sandbox/internal/policy"
)

type presetsFile struct {
	Version int             `json:"version"`
	Presets []policy.Preset `json:"presets"`
}

// LoadCustomPresets loads user-created presets from DATA_ROOT/presets.json.
// A missing file means no custom presets.
func LoadCustomPresets(root string) ([]policy.Preset, error) {
	path := paths.PresetsPath(root)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return []policy.Preset{}, nil
	}
	if err != nil {
		return nil, err
	}
	var file presetsFile
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("decode presets: %w", err)
	}
	if file.Version != policy.PresetsVersion {
		return nil, fmt.Errorf("unsupported presets version %d", file.Version)
	}
	seen := map[string]bool{}
	out := make([]policy.Preset, 0, len(file.Presets))
	for _, raw := range file.Presets {
		p, err := policy.NormalizePreset(raw)
		if err != nil {
			return nil, fmt.Errorf("preset %q: %w", raw.Name, err)
		}
		if policy.IsBuiltinPresetName(p.Name) {
			return nil, fmt.Errorf("custom preset %q conflicts with a built-in preset", p.Name)
		}
		if seen[p.Name] {
			return nil, fmt.Errorf("duplicate custom preset %q", p.Name)
		}
		seen[p.Name] = true
		p.Builtin = false
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ListPresets returns built-in presets first, followed by sorted custom
// presets from the durable config directory.
func ListPresets(root string) ([]policy.Preset, error) {
	builtins := policy.BuiltinPresets()
	custom, err := LoadCustomPresets(root)
	if err != nil {
		return builtins, err
	}
	out := make([]policy.Preset, 0, len(builtins)+len(custom))
	out = append(out, builtins...)
	out = append(out, custom...)
	return out, nil
}

func saveCustomPresets(root string, presets []policy.Preset) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	sort.Slice(presets, func(i, j int) bool { return presets[i].Name < presets[j].Name })
	for i := range presets {
		presets[i].Builtin = false
	}
	file := presetsFile{Version: policy.PresetsVersion, Presets: presets}
	if file.Presets == nil {
		file.Presets = []policy.Preset{}
	}
	return writeJSONAtomic(paths.PresetsPath(root), file, 0o600)
}

// SaveCustomPreset appends a new custom preset, rejecting built-in names and
// duplicates. Existing custom presets are never overwritten.
func SaveCustomPreset(root string, p policy.Preset) ([]policy.Preset, error) {
	np, err := policy.NormalizePreset(p)
	if err != nil {
		return nil, err
	}
	if np.Builtin || policy.IsBuiltinPresetName(np.Name) {
		return nil, fmt.Errorf("preset %q conflicts with a built-in preset", np.Name)
	}
	np.Builtin = false
	custom, err := LoadCustomPresets(root)
	if err != nil {
		return nil, err
	}
	for _, existing := range custom {
		if existing.Name == np.Name {
			return nil, fmt.Errorf("preset %q already exists; delete it first to replace it", np.Name)
		}
	}
	custom = append(custom, np)
	if err := saveCustomPresets(root, custom); err != nil {
		return nil, err
	}
	return custom, nil
}

// DeleteCustomPreset removes a user-created preset from presets.json.
func DeleteCustomPreset(root, name string) ([]policy.Preset, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if policy.IsBuiltinPresetName(name) {
		return nil, fmt.Errorf("built-in preset %q cannot be deleted", name)
	}
	custom, err := LoadCustomPresets(root)
	if err != nil {
		return nil, err
	}
	kept := make([]policy.Preset, 0, len(custom))
	found := false
	for _, p := range custom {
		if p.Name == name {
			found = true
			continue
		}
		kept = append(kept, p)
	}
	if !found {
		return nil, fmt.Errorf("custom preset %q not found", name)
	}
	if err := saveCustomPresets(root, kept); err != nil {
		return nil, err
	}
	return kept, nil
}
