package paths

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const AppName = "ompbox"

// DataRoot returns the durable per-user data directory.
func DataRoot() string {
	if v := os.Getenv("OMPBOX_DATA_ROOT"); v != "" && filepath.IsAbs(v) {
		return filepath.Clean(v)
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" && filepath.IsAbs(v) {
		return filepath.Join(v, AppName)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".local", "share", AppName)
	}
	return filepath.Join(home, ".local", "share", AppName)
}

// RuntimeRoot returns a private runtime directory, falling back when
// XDG_RUNTIME_DIR is missing or unusable. Existing directories must be owned by
// the current user and have no group/other permissions.
func RuntimeRoot() (string, error) {
	uid := os.Geteuid()
	candidates := make([]string, 0, 4)
	if v := os.Getenv("OMPBOX_RUNTIME_ROOT"); v != "" && filepath.IsAbs(v) {
		candidates = append(candidates, filepath.Clean(v))
	}
	if v := os.Getenv("XDG_RUNTIME_DIR"); v != "" && filepath.IsAbs(v) {
		candidates = append(candidates, filepath.Join(v, AppName))
	}
	if uid >= 0 {
		candidates = append(candidates, filepath.Join("/run/user", fmt.Sprint(uid), AppName))
	}
	candidates = append(candidates, filepath.Join(os.TempDir(), fmt.Sprintf("%s-%d", AppName, uid)))

	var firstErr error
	for _, candidate := range candidates {
		if err := preparePrivateDir(candidate, uid); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return candidate, nil
	}
	if firstErr == nil {
		firstErr = errors.New("no runtime directory candidate")
	}
	return "", fmt.Errorf("secure runtime directory unavailable: %w", firstErr)
}

func preparePrivateDir(path string, uid int) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
		fi, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != uid {
		return fmt.Errorf("%s is not owned by uid %d", path, uid)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
		fi, err = os.Lstat(path)
		if err != nil {
			return err
		}
	}
	if env := os.Getenv("XDG_RUNTIME_DIR"); env != "" && filepath.Dir(path) == env {
		// XDG_RUNTIME_DIR itself can be 0700; no extra check needed.
	}
	return nil
}

func InstanceDir(root, name string) string { return filepath.Join(root, name) }
func PolicyPath(root, name string) string {
	return filepath.Join(InstanceDir(root, name), "policy.json")
}
func PresetsPath(root string) string {
	return filepath.Join(root, "presets.json")
}
func OMPProfilesPath(root string) string {
	return filepath.Join(root, "omp-profiles.json")
}
func InstancePath(root, name string) string {
	return filepath.Join(InstanceDir(root, name), "instance.json")
}
func OverlayPath(root, name string) string {
	return filepath.Join(InstanceDir(root, name), "overlay.qcow2")
}
func KeyPath(root, name string) string {
	return filepath.Join(InstanceDir(root, name), "id_ed25519")
}
func KnownHostsPath(root, name string) string {
	return filepath.Join(InstanceDir(root, name), "known_hosts")
}
func SeedISOPath(root, name string) string {
	return filepath.Join(InstanceDir(root, name), "seed.iso")
}
func LogPath(root, name string) string {
	return filepath.Join(InstanceDir(root, name), "supervisor.log")
}

func RuntimeInstanceDir(runtimeRoot, name string) string {
	return filepath.Join(runtimeRoot, name)
}

func PrepareRuntimeInstance(runtimeRoot, name string) (string, error) {
	dir := RuntimeInstanceDir(runtimeRoot, name)
	uid := os.Geteuid()
	if err := preparePrivateDir(dir, uid); err != nil {
		return "", err
	}
	return dir, nil
}
func LockPath(runtimeRoot, name string) string {
	return filepath.Join(RuntimeInstanceDir(runtimeRoot, name), "supervisor.lock")
}
func ControlSocket(runtimeRoot, name string) string {
	return filepath.Join(RuntimeInstanceDir(runtimeRoot, name), "control.sock")
}
func QMPSocket(runtimeRoot, name string) string {
	return filepath.Join(RuntimeInstanceDir(runtimeRoot, name), "qmp.sock")
}
func QGASocket(runtimeRoot, name string) string {
	return filepath.Join(RuntimeInstanceDir(runtimeRoot, name), "qga.sock")
}
func SSHSocket(runtimeRoot, name string) string {
	return filepath.Join(RuntimeInstanceDir(runtimeRoot, name), "ssh.sock")
}
func EgressSocket(runtimeRoot, name string) string {
	return filepath.Join(RuntimeInstanceDir(runtimeRoot, name), "egress.sock")
}
func DNSSocket(runtimeRoot, name string) string {
	return filepath.Join(RuntimeInstanceDir(runtimeRoot, name), "dns.sock")
}
func ShareSocket(runtimeRoot, name string, slot int) string {
	return filepath.Join(RuntimeInstanceDir(runtimeRoot, name), fmt.Sprintf("fs-%d.sock", slot))
}

func ImagesDir(root string) string { return filepath.Join(root, "images") }
func GuestImage(root string) string {
	return filepath.Join(ImagesDir(root), "guest.qcow2")
}
func ImageManifest(root string) string {
	return filepath.Join(ImagesDir(root), "manifest.json")
}
func CreateSocket(root, name string) string { return filepath.Join(root, ".create.lock") }

func Version() string { return "0.1.0" }
