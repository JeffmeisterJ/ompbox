package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"ompbox/internal/paths"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
)

var instanceNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

func ValidateInstanceName(name string) error {
	if !instanceNameRe.MatchString(name) {
		return fmt.Errorf("invalid instance name %q (use [a-z0-9][a-z0-9_-]{0,31})", name)
	}
	return nil
}

func ValidateSpec(spec protocol.InstanceSpec) error {
	if err := ValidateInstanceName(spec.Name); err != nil {
		return err
	}
	if spec.MemoryMiB < 256 || spec.MemoryMiB > 262144 {
		return fmt.Errorf("memory must be 256-262144 MiB")
	}
	if spec.VCPUs < 1 || spec.VCPUs > 64 {
		return fmt.Errorf("vCPUs must be 1-64")
	}
	if spec.DiskGiB < 1 || spec.DiskGiB > 4096 {
		return fmt.Errorf("disk size must be 1-4096 GiB")
	}
	if spec.OMPConfigProfile != "" {
		if err := ValidateOMPProfileName(spec.OMPConfigProfile); err != nil {
			return err
		}
	}
	return nil
}

// CreateParams are the mutable create-time defaults from the New form.
type CreateParams struct {
	Name      string
	MemoryMiB int
	VCPUs     int
	DiskGiB   int
	BaseImage string
	// OMPConfigProfile seeds the sandbox OMP config on first boot.
	OMPConfigProfile string
	// Policy seeds the instance's desired policy. Zero means empty/offline.
	Policy policy.Policy
}

func prepareInitialPolicy(desired policy.Policy) (policy.Policy, error) {
	pol, err := policy.PreparePolicyForApply(desired)
	if err != nil {
		return policy.Policy{}, fmt.Errorf("initial policy: %w", err)
	}
	pol.Generation = 1
	return pol, nil
}

// CreateInstance atomically creates the instance directory. It refuses existing
// or partial instance paths and never overwrites durable state.
func CreateInstance(root string, p CreateParams) (protocol.InstanceSpec, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return protocol.InstanceSpec{}, err
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return protocol.InstanceSpec{}, err
	}
	lock, err := os.OpenFile(paths.CreateSocket(root, p.Name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return protocol.InstanceSpec{}, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return protocol.InstanceSpec{}, fmt.Errorf("lock create: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	if err := ValidateInstanceName(p.Name); err != nil {
		return protocol.InstanceSpec{}, err
	}
	base := p.BaseImage
	if base == "" {
		base = paths.GuestImage(root)
	}
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return protocol.InstanceSpec{}, err
	}
	if fi, err := os.Stat(baseAbs); err != nil {
		return protocol.InstanceSpec{}, fmt.Errorf("guest base image %s: %w (run scripts/build-image.sh)", baseAbs, err)
	} else if !fi.Mode().IsRegular() {
		return protocol.InstanceSpec{}, fmt.Errorf("guest base image is not a regular file: %s", baseAbs)
	}
	finalDir := paths.InstanceDir(root, p.Name)
	if _, err := os.Lstat(finalDir); err == nil {
		return protocol.InstanceSpec{}, fmt.Errorf("instance %q already exists", p.Name)
	} else if !errors.Is(err, os.ErrNotExist) {
		return protocol.InstanceSpec{}, err
	}
	var ompConfig, ompModels []byte
	hasOMPConfig := p.OMPConfigProfile != ""
	hasOMPModels := false
	if hasOMPConfig {
		profile, err := GetOMPProfile(root, p.OMPConfigProfile)
		if err != nil {
			return protocol.InstanceSpec{}, fmt.Errorf("OMP config profile: %w", err)
		}
		ompConfig = []byte(profile.Config)
		hasOMPModels = profile.ModelsConfig != ""
		ompModels = []byte(profile.ModelsConfig)
	}
	spec := protocol.InstanceSpec{
		Name:             p.Name,
		MemoryMiB:        p.MemoryMiB,
		VCPUs:            p.VCPUs,
		DiskGiB:          p.DiskGiB,
		BaseImage:        baseAbs,
		OMPConfigProfile: strings.ToLower(strings.TrimSpace(p.OMPConfigProfile)),
		CreatedAt:        time.Now().UTC(),
	}
	if spec.MemoryMiB == 0 {
		spec.MemoryMiB = 4096
	}
	if spec.VCPUs == 0 {
		spec.VCPUs = 2
	}
	if spec.DiskGiB == 0 {
		spec.DiskGiB = 20
	}
	if err := ValidateSpec(spec); err != nil {
		return protocol.InstanceSpec{}, err
	}

	tmpDir, err := os.MkdirTemp(root, ".create-"+p.Name+"-")
	if err != nil {
		return protocol.InstanceSpec{}, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return protocol.InstanceSpec{}, err
	}

	if err := writeJSONAtomic(filepath.Join(tmpDir, "instance.json"), spec, 0o600); err != nil {
		return protocol.InstanceSpec{}, err
	}
	pol, err := prepareInitialPolicy(p.Policy)
	if err != nil {
		return protocol.InstanceSpec{}, err
	}
	if err := SavePolicyAt(filepath.Join(tmpDir, "policy.json"), pol); err != nil {
		return protocol.InstanceSpec{}, err
	}
	keyPath := filepath.Join(tmpDir, "id_ed25519")
	cmd := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", keyPath, "-C", "ompbox-"+p.Name)
	if out, err := cmd.CombinedOutput(); err != nil {
		return protocol.InstanceSpec{}, fmt.Errorf("ssh-keygen: %w: %s", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(keyPath, 0o600)
	if err := createSeed(tmpDir, p.Name, keyPath+".pub", ompConfig, hasOMPConfig, ompModels, hasOMPModels); err != nil {
		return protocol.InstanceSpec{}, err
	}
	overlay := filepath.Join(tmpDir, "overlay.qcow2")
	cmd = exec.Command("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", baseAbs, overlay, fmt.Sprintf("%dG", spec.DiskGiB))
	if out, err := cmd.CombinedOutput(); err != nil {
		return protocol.InstanceSpec{}, fmt.Errorf("qemu-img create overlay: %w: %s", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(overlay, 0o600)
	_ = os.Remove(keyPath + ".pub")

	if err := os.Rename(tmpDir, finalDir); err != nil {
		if _, stErr := os.Lstat(finalDir); stErr == nil {
			return protocol.InstanceSpec{}, fmt.Errorf("instance %q already exists", p.Name)
		}
		return protocol.InstanceSpec{}, fmt.Errorf("commit instance directory: %w", err)
	}
	cleanup = false
	return spec, nil
}

func createSeed(dir, name, pubKeyPath string, ompConfig []byte, hasOMPConfig bool, ompModels []byte, hasOMPModels bool) error {
	pub, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return err
	}
	uid := os.Geteuid()
	gid := os.Getegid()
	var rb [16]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return err
	}
	instanceID := fmt.Sprintf("ompbox-%s-%s", name, hex.EncodeToString(rb[:8]))
	meta := fmt.Sprintf("instance-id: %s\nlocal-hostname: ompbox-%s\n", instanceID, name)
	key := strings.TrimSpace(string(pub))
	userData := buildSeedUserData(key, uid, gid, ompConfig, hasOMPConfig, ompModels, hasOMPModels)
	metaPath := filepath.Join(dir, "meta-data")
	dataPath := filepath.Join(dir, "user-data")
	if err := os.WriteFile(metaPath, []byte(meta), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(dataPath, []byte(userData), 0o600); err != nil {
		return err
	}
	cmd := exec.Command("mkisofs", "-quiet", "-output", filepath.Join(dir, "seed.iso"), "-volid", "cidata", "-joliet", "-rock", metaPath, dataPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("mkisofs seed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(filepath.Join(dir, "seed.iso"), 0o600)
	_ = os.Remove(metaPath)
	_ = os.Remove(dataPath)
	return nil
}

func buildSeedUserData(key string, uid, gid int, ompConfig []byte, hasOMPConfig bool, ompModels []byte, hasOMPModels bool) string {
	var stages strings.Builder
	if hasOMPConfig {
		fmt.Fprintf(&stages, "  - path: /tmp/ompbox-omp-config.yml\n    owner: root:root\n    permissions: '0600'\n    encoding: b64\n    content: %s\n", base64.StdEncoding.EncodeToString(ompConfig))
	}
	if hasOMPModels {
		fmt.Fprintf(&stages, "  - path: /tmp/ompbox-omp-models.yml\n    owner: root:root\n    permissions: '0600'\n    encoding: b64\n    content: %s\n", base64.StdEncoding.EncodeToString(ompModels))
	}
	writeFiles := ""
	if stages.Len() > 0 {
		writeFiles = "write_files:\n" + stages.String()
	}
	installCmd := fmt.Sprintf("install -d -m 0700 -o %d -g %d /home/omp/.omp /home/omp/.omp/agent", uid, gid)
	installCmd += fmt.Sprintf("; if [ -f /tmp/ompbox-omp-config.yml ]; then install -m 0600 -o %d -g %d /tmp/ompbox-omp-config.yml /home/omp/.omp/agent/config.yml && rm -f /tmp/ompbox-omp-config.yml; elif [ -f /etc/ompbox/omp-config.yml ]; then install -m 0600 -o %d -g %d /etc/ompbox/omp-config.yml /home/omp/.omp/agent/config.yml; fi", uid, gid, uid, gid)
	installCmd += fmt.Sprintf("; if [ -f /tmp/ompbox-omp-models.yml ]; then install -m 0600 -o %d -g %d /tmp/ompbox-omp-models.yml /home/omp/.omp/agent/models.yml && rm -f /tmp/ompbox-omp-models.yml; elif [ -f /etc/ompbox/omp-models.yml ]; then install -m 0600 -o %d -g %d /etc/ompbox/omp-models.yml /home/omp/.omp/agent/models.yml; fi", uid, gid, uid, gid)
	installCmd += fmt.Sprintf("; chown -R %d:%d /home/omp/.omp", uid, gid)
	return fmt.Sprintf(`#cloud-config
disable_root: true
ssh_pwauth: false
%susers:
  - name: omp
    gecos: omp sandbox user
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - %s
runcmd:
  - [sh, -c, "getent group omp >/dev/null || groupadd omp; groupmod -o -g %d omp; usermod -o -u %d -g %d omp; chown -R %d:%d /home/omp; true"]
  - [sh, -c, "rm -f /root/.ssh/authorized_keys; true"]
  - [sh, -c, "%s"]
`, writeFiles, key, gid, uid, gid, uid, gid, installCmd)
}

func ListInstances(root string) ([]protocol.InstanceSpec, error) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return []protocol.InstanceSpec{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]protocol.InstanceSpec, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || !instanceNameRe.MatchString(e.Name()) {
			continue
		}
		spec, err := LoadInstance(root, e.Name())
		if err != nil {
			continue
		}
		out = append(out, spec)
	}
	return out, nil
}

func LoadInstance(root, name string) (protocol.InstanceSpec, error) {
	if err := ValidateInstanceName(name); err != nil {
		return protocol.InstanceSpec{}, err
	}
	var spec protocol.InstanceSpec
	b, err := os.ReadFile(paths.InstancePath(root, name))
	if err != nil {
		return spec, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return spec, fmt.Errorf("read instance %q: %w", name, err)
	}
	if err := ValidateSpec(spec); err != nil {
		return spec, err
	}
	if spec.Name != name {
		return spec, fmt.Errorf("instance directory %q contains metadata for %q", name, spec.Name)
	}
	return spec, nil
}

func InstanceExists(root, name string) bool {
	if err := ValidateInstanceName(name); err != nil {
		return false
	}
	_, err := os.Stat(paths.InstancePath(root, name))
	return err == nil
}

func LoadPolicy(root, name string) (policy.Policy, error) {
	if err := ValidateInstanceName(name); err != nil {
		return policy.Policy{}, err
	}
	return LoadPolicyAt(paths.PolicyPath(root, name))
}

func LoadPolicyAt(path string) (policy.Policy, error) {
	var p policy.Policy
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("decode policy: %w", err)
	}
	if err := policy.ValidateAll(p); err != nil {
		return p, err
	}
	// Normalize syntax only: existing missing share sources remain valid.
	n, err := policy.Normalize(p)
	if err != nil {
		return p, err
	}
	n.Generation = p.Generation
	return n, nil
}

func SavePolicy(root, name string, p policy.Policy) error {
	if err := ValidateInstanceName(name); err != nil {
		return err
	}
	return SavePolicyAt(paths.PolicyPath(root, name), p)
}

func SavePolicyAt(path string, p policy.Policy) error {
	if err := policy.ValidateAll(p); err != nil {
		return err
	}
	return writeJSONAtomic(path, p, 0o600)
}

func writeJSONAtomic(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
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

// DestroyInstance removes only the instance data directory, never host share
// sources. Callers must ensure the supervisor has closed its sockets first.
func DestroyInstance(root, name string) error {
	if err := ValidateInstanceName(name); err != nil {
		return err
	}
	dir := paths.InstanceDir(root, name)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("instance %q not found", name)
	}
	return os.RemoveAll(dir)
}
