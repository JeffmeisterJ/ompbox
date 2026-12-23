package guest

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// Run executes a hidden guest-side subcommand.
//
// Supported commands:
//
//	guest mount <tag> <name> <ro|rw>
//	guest revoke <name>
//	guest netproxy
func Run(args []string) error {
	if len(args) > 0 && args[0] == "guest" {
		args = args[1:]
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: guest mount <tag> <name> <ro|rw> | guest revoke <name>")
	}
	switch args[0] {
	case "mount":
		if len(args) != 4 {
			return fmt.Errorf("usage: guest mount <tag> <name> <ro|rw>")
		}
		return runMount(args[1], args[2], args[3])
	case "revoke":
		if len(args) != 2 {
			return fmt.Errorf("usage: guest revoke <name>")
		}
		return runRevoke(args[1])
	case "netproxy":
		if len(args) != 1 {
			return fmt.Errorf("usage: guest netproxy")
		}
		return RunNetProxy()
	default:
		return fmt.Errorf("unknown guest command %q", args[0])
	}
}

func runMount(tag, name, mode string) error {
	if err := validateTag(tag); err != nil {
		return err
	}
	if err := validateName(name); err != nil {
		return err
	}
	ro, err := validateMode(mode)
	if err != nil {
		return err
	}
	if err := requireRoot("guest mount"); err != nil {
		return err
	}
	if err := ensureMountRoot(); err != nil {
		return err
	}
	target := filepath.Join(mntRoot, name)
	if err := prepareMountpoint(target); err != nil {
		return err
	}

	if mounted, _, _, err := lookupMount(target); err != nil {
		return err
	} else if mounted {
		if err := unmountRetry(target, 5); err != nil {
			return fmt.Errorf("existing mount at %s cannot be removed: %w", target, err)
		}
	}

	flags := uintptr(0)
	if ro {
		flags |= syscall.MS_RDONLY
	}
	deadline := time.Now().Add(10 * time.Second)
	var mountErr error
	for {
		err = syscall.Mount(tag, target, "virtiofs", flags, "")
		if err == nil {
			mountErr = nil
			break
		}
		mountErr = fmt.Errorf("mount virtiofs tag %q at %s: %w", tag, target, err)
		if !errors.Is(err, syscall.ENODEV) && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EINVAL) {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if mountErr != nil {
		return mountErr
	}

	verifyErr := verifyMounted(target, ro)
	if verifyErr != nil {
		_ = syscall.Unmount(target, 0)
		return verifyErr
	}
	return nil
}

func ensureMountRoot() error {
	if info, err := os.Lstat("/mnt"); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat /mnt: %w", err)
		}
		if err := os.Mkdir("/mnt", 0o755); err != nil && !os.IsExist(err) {
			return fmt.Errorf("create /mnt: %w", err)
		}
	} else if isSymlink(info) || !info.IsDir() || !statOwnedRoot(info) {
		return fmt.Errorf("/mnt must be a root-owned directory")
	}

	info, err := os.Lstat(mntRoot)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat %s: %w", mntRoot, err)
		}
		if err := os.Mkdir(mntRoot, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", mntRoot, err)
		}
		info, err = os.Lstat(mntRoot)
		if err != nil {
			return fmt.Errorf("stat %s: %w", mntRoot, err)
		}
	}
	if isSymlink(info) || !info.IsDir() {
		return fmt.Errorf("%s must be a directory, not a symlink or file", mntRoot)
	}
	if !statOwnedRoot(info) {
		return fmt.Errorf("%s must be owned by root", mntRoot)
	}
	if info.Mode().Perm() != 0o755 {
		if err := os.Chmod(mntRoot, 0o755); err != nil {
			return fmt.Errorf("chmod %s: %w", mntRoot, err)
		}
	}
	return nil
}

// prepareMountpoint verifies the mountpoint directory, creating it when needed.
// Existing symlinks or non-directories are always refused.
func prepareMountpoint(target string) error {
	info, err := os.Lstat(target)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat %s: %w", target, err)
		}
		if err := os.Mkdir(target, 0o755); err != nil {
			return fmt.Errorf("create mountpoint %s: %w", target, err)
		}
		info, err = os.Lstat(target)
		if err != nil {
			return fmt.Errorf("stat %s: %w", target, err)
		}
	}
	if isSymlink(info) {
		return fmt.Errorf("refusing symlink mountpoint %s", target)
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing non-directory mountpoint %s", target)
	}
	if !statOwnedRoot(info) {
		return fmt.Errorf("mountpoint %s must be owned by root", target)
	}
	if info.Mode().Perm() != 0o755 {
		if err := os.Chmod(target, 0o755); err != nil {
			return fmt.Errorf("chmod %s: %w", target, err)
		}
	}
	return nil
}

func verifyMounted(target string, wantRO bool) error {
	var lastErr error
	for range 10 {
		mounted, ro, fstype, err := lookupMount(target)
		if err != nil {
			lastErr = err
		} else if mounted && fstype == "virtiofs" {
			if wantRO && !ro {
				return fmt.Errorf("%s mounted virtiofs but not read-only", target)
			}
			if !wantRO && ro {
				return fmt.Errorf("%s mounted virtiofs as read-only, expected read-write", target)
			}
			return nil
		} else if mounted {
			return fmt.Errorf("%s is mounted with filesystem %q, expected virtiofs", target, fstype)
		} else {
			lastErr = fmt.Errorf("%s is not present in /proc/self/mountinfo after mount", target)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%s mount verification failed", target)
	}
	return fmt.Errorf("verify mount %s: %w", target, lastErr)
}

func unmountRetry(target string, attempts int) error {
	var lastErr error
	for i := range attempts {
		err := syscall.Unmount(target, 0)
		if err == nil || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOENT) {
			return nil
		}
		lastErr = err
		if i+1 < attempts && errors.Is(err, syscall.EBUSY) {
			time.Sleep(100 * time.Millisecond)
		}
	}
	return lastErr
}

func runRevoke(name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	if err := requireRoot("guest revoke"); err != nil {
		return err
	}
	target := filepath.Join(mntRoot, name)
	info, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", target, err)
	}
	if isSymlink(info) {
		return fmt.Errorf("refusing symlink mountpoint %s", target)
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing non-directory mountpoint %s", target)
	}

	mounted, _, fstype, err := lookupMount(target)
	if err != nil {
		return err
	}
	if !mounted {
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove mountpoint %s: %w", target, err)
		}
		return nil
	}
	if fstype != "virtiofs" {
		return fmt.Errorf("%s is mounted with filesystem %q, refusing to unmount", target, fstype)
	}

	exclude := ancestorPIDs()
	killReferencing(target, exclude)

	var unmountErr error
	for i := range 15 {
		err := syscall.Unmount(target, 0)
		if err == nil || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOENT) {
			unmountErr = nil
			break
		}
		unmountErr = err
		if errors.Is(err, syscall.EBUSY) {
			if i+1 < 15 {
				time.Sleep(100 * time.Millisecond)
			}
			continue
		}
		break
	}
	if unmountErr != nil && errors.Is(unmountErr, syscall.EBUSY) {
		ompUID, uidErr := lookupUID("omp")
		if uidErr != nil {
			return fmt.Errorf("unmount %s: %w (cannot resolve omp uid to kill holders: %v)", target, unmountErr, uidErr)
		}
		killUID(ompUID, exclude)
		for i := range 20 {
			err := syscall.Unmount(target, 0)
			if err == nil || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOENT) {
				unmountErr = nil
				break
			}
			unmountErr = err
			if i+1 < 20 {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	if unmountErr != nil {
		return fmt.Errorf("unmount %s: %w", target, unmountErr)
	}

	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove mountpoint %s: %w", target, err)
	}
	return nil
}

func lookupUID(name string) (uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	v, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("parse uid %q for user %s: %w", u.Uid, name, err)
	}
	return uint32(v), nil
}
