package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"ompbox/internal/paths"
)

const (
	OMPProfilesVersion = 1
	MaxOMPProfileName  = 32
	MaxOMPProfileDesc  = 240
	MaxOMPConfigBytes  = 1 << 20
	MaxOMPModelsBytes  = 1 << 20
)

var ompProfileNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

type OMPProfile struct {
	Name           string    `json:"name"`
	Description    string    `json:"description,omitempty"`
	Config         string    `json:"config"`
	ModelsConfig   string    `json:"models_config,omitempty"`
	SourceInstance string    `json:"source_instance,omitempty"`
	CreatedAt      time.Time `json:"created_at,omitempty"`
}

type ompProfilesFile struct {
	Version  int          `json:"version"`
	Profiles []OMPProfile `json:"profiles"`
}

func ValidateOMPProfileName(name string) error {
	if !ompProfileNameRe.MatchString(name) {
		return fmt.Errorf("invalid OMP profile name %q (use [a-z0-9][a-z0-9_-]{0,31})", name)
	}
	return nil
}

func NormalizeOMPProfile(p OMPProfile) (OMPProfile, error) {
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	if err := ValidateOMPProfileName(p.Name); err != nil {
		return p, err
	}
	p.Description = strings.TrimSpace(p.Description)
	p.Description = strings.Join(strings.Fields(p.Description), " ")
	if !utf8.ValidString(p.Description) {
		return p, errors.New("OMP profile description is not valid UTF-8")
	}
	if utf8.RuneCountInString(p.Description) > MaxOMPProfileDesc {
		return p, fmt.Errorf("OMP profile description exceeds %d characters", MaxOMPProfileDesc)
	}
	if len(p.Config) > MaxOMPConfigBytes {
		return p, fmt.Errorf("OMP config exceeds %d bytes", MaxOMPConfigBytes)
	}
	if !utf8.ValidString(p.Config) {
		return p, errors.New("OMP config is not valid UTF-8")
	}
	if len(p.ModelsConfig) > MaxOMPModelsBytes {
		return p, fmt.Errorf("OMP models config exceeds %d bytes", MaxOMPModelsBytes)
	}
	if !utf8.ValidString(p.ModelsConfig) {
		return p, errors.New("OMP models config is not valid UTF-8")
	}
	p.SourceInstance = strings.TrimSpace(p.SourceInstance)
	if p.SourceInstance != "" && !instanceNameRe.MatchString(p.SourceInstance) {
		return p, fmt.Errorf("invalid OMP profile source instance %q", p.SourceInstance)
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	} else {
		p.CreatedAt = p.CreatedAt.UTC()
	}
	return p, nil
}

func LoadOMPProfiles(root string) ([]OMPProfile, error) {
	path := paths.OMPProfilesPath(root)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return []OMPProfile{}, nil
	}
	if err != nil {
		return nil, err
	}
	var file ompProfilesFile
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("decode OMP profiles: %w", err)
	}
	if file.Version != OMPProfilesVersion {
		return nil, fmt.Errorf("unsupported OMP profiles version %d", file.Version)
	}
	seen := map[string]bool{}
	out := make([]OMPProfile, 0, len(file.Profiles))
	for _, raw := range file.Profiles {
		p, err := NormalizeOMPProfile(raw)
		if err != nil {
			return nil, fmt.Errorf("OMP profile %q: %w", raw.Name, err)
		}
		if seen[p.Name] {
			return nil, fmt.Errorf("duplicate OMP profile %q", p.Name)
		}
		seen[p.Name] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func saveOMPProfiles(root string, profiles []OMPProfile) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].Name < profiles[j].Name })
	file := ompProfilesFile{Version: OMPProfilesVersion, Profiles: profiles}
	if file.Profiles == nil {
		file.Profiles = []OMPProfile{}
	}
	return writeJSONAtomic(paths.OMPProfilesPath(root), file, 0o600)
}

func SaveOMPProfile(root string, p OMPProfile) ([]OMPProfile, error) {
	np, err := NormalizeOMPProfile(p)
	if err != nil {
		return nil, err
	}
	profiles, err := LoadOMPProfiles(root)
	if err != nil {
		return nil, err
	}
	for _, existing := range profiles {
		if existing.Name == np.Name {
			return nil, fmt.Errorf("OMP profile %q already exists; delete it first to replace it", np.Name)
		}
	}
	profiles = append(profiles, np)
	if err := saveOMPProfiles(root, profiles); err != nil {
		return nil, err
	}
	return profiles, nil
}

func GetOMPProfile(root, name string) (OMPProfile, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if err := ValidateOMPProfileName(name); err != nil {
		return OMPProfile{}, err
	}
	profiles, err := LoadOMPProfiles(root)
	if err != nil {
		return OMPProfile{}, err
	}
	for _, p := range profiles {
		if p.Name == name {
			return p, nil
		}
	}
	return OMPProfile{}, fmt.Errorf("OMP profile %q not found", name)
}

func DeleteOMPProfile(root, name string) ([]OMPProfile, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if err := ValidateOMPProfileName(name); err != nil {
		return nil, err
	}
	profiles, err := LoadOMPProfiles(root)
	if err != nil {
		return nil, err
	}
	kept := make([]OMPProfile, 0, len(profiles))
	found := false
	for _, p := range profiles {
		if p.Name == name {
			found = true
			continue
		}
		kept = append(kept, p)
	}
	if !found {
		return nil, fmt.Errorf("OMP profile %q not found", name)
	}
	if err := saveOMPProfiles(root, kept); err != nil {
		return nil, err
	}
	return kept, nil
}

func ExportOMPProfile(path string, p OMPProfile) error {
	np, err := NormalizeOMPProfile(p)
	if err != nil {
		return err
	}
	return exportOMPText(path, np.Config)
}

func ExportOMPModels(path string, p OMPProfile) error {
	np, err := NormalizeOMPProfile(p)
	if err != nil {
		return err
	}
	if np.ModelsConfig == "" {
		return errors.New("OMP profile has no models config")
	}
	return exportOMPText(path, np.ModelsConfig)
}

func exportOMPText(path, content string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("export path is empty")
	}
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		return fmt.Errorf("export path is a directory: %s", path)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dirOf(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, []byte(content), 0o600)
}

func dirOf(path string) string {
	i := strings.LastIndexByte(path, '/')
	if i <= 0 {
		return "."
	}
	return path[:i]
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	dir := dirOf(path)
	tmp, err := os.CreateTemp(dir, ".tmp-"+pathBase(path)+"-")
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
	if err := tmp.Chmod(mode); err != nil {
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

func pathBase(path string) string {
	i := strings.LastIndexByte(path, '/')
	if i < 0 {
		return path
	}
	return path[i+1:]
}
