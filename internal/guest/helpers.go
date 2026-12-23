package guest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

var (
	tagRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,36}$`)
	nameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	modeRW  = "rw"
	modeRO  = "ro"
	mntRoot = "/mnt/omp"
)

// parseOctalEscapes decodes the octal escape sequences used by /proc mountinfo.
func unescapeMountPath(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			v, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
			if err == nil {
				b = append(b, byte(v))
				i += 3
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

type mountEntry struct {
	point  string
	ro     bool
	fstype string
}

func readMountInfo() ([]mountEntry, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("read /proc/self/mountinfo: %w", err)
	}
	lines := strings.Split(string(data), "\n")
	entries := make([]mountEntry, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			continue
		}
		left := strings.Fields(parts[0])
		right := strings.Fields(parts[1])
		if len(left) < 6 || len(right) < 1 {
			continue
		}
		opts := strings.Split(left[5], ",")
		ro := false
		for _, o := range opts {
			if o == "ro" {
				ro = true
				break
			}
		}
		entries = append(entries, mountEntry{
			point:  unescapeMountPath(left[4]),
			ro:     ro,
			fstype: right[0],
		})
	}
	return entries, nil
}

func lookupMount(target string) (mounted bool, ro bool, fstype string, err error) {
	entries, err := readMountInfo()
	if err != nil {
		return false, false, "", err
	}
	clean := filepath.Clean(target)
	for _, e := range entries {
		if filepath.Clean(e.point) == clean {
			return true, e.ro, e.fstype, nil
		}
	}
	return false, false, "", nil
}

func requireRoot(what string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("%s requires root (euid=%d)", what, os.Geteuid())
	}
	return nil
}

func validateName(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid share name %q: must match %s", name, nameRe.String())
	}
	return nil
}

func validateTag(tag string) error {
	if !tagRe.MatchString(tag) || tag == "." || tag == ".." {
		return fmt.Errorf("invalid virtiofs tag %q: must match %s", tag, tagRe.String())
	}
	return nil
}

func validateMode(mode string) (bool, error) {
	switch mode {
	case modeRW:
		return false, nil
	case modeRO:
		return true, nil
	default:
		return false, fmt.Errorf("invalid mode %q: expected %q or %q", mode, modeRO, modeRW)
	}
}

func statOwnedRoot(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

func isSymlink(info os.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0
}

// ancestorPIDs returns the current process, its ancestors, and PID 1.
func ancestorPIDs() map[int]bool {
	out := map[int]bool{1: true}
	pid := os.Getpid()
	for pid > 1 && !out[pid] {
		out[pid] = true
		pid = parentPID(pid)
	}
	return out
}

func parentPID(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(data)
	i := strings.LastIndex(s, ")")
	if i < 0 || i+1 >= len(s) {
		return 0
	}
	fields := strings.Fields(s[i+1:])
	if len(fields) < 2 {
		return 0
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return ppid
}

func stripDeleted(p string) string {
	return strings.TrimSuffix(p, " (deleted)")
}

func pathUnder(path, target string) bool {
	path = stripDeleted(path)
	return path == target || strings.HasPrefix(path, target+"/")
}

func pidReferences(pid int, target string) bool {
	base := fmt.Sprintf("/proc/%d", pid)
	for _, kind := range []string{"cwd", "exe", "root"} {
		if p, err := os.Readlink(filepath.Join(base, kind)); err == nil {
			if kind == "root" && p == "/" {
				continue
			}
			if pathUnder(p, target) {
				return true
			}
		}
	}
	fdDir := filepath.Join(base, "fd")
	if fds, err := os.ReadDir(fdDir); err == nil {
		for _, fd := range fds {
			if p, err := os.Readlink(filepath.Join(fdDir, fd.Name())); err == nil {
				if pathUnder(p, target) {
					return true
				}
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(base, "maps")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 6 {
				continue
			}
			p := strings.Join(fields[5:], " ")
			if pathUnder(p, target) {
				return true
			}
		}
	}
	return false
}

func listPIDs(exclude map[int]bool) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	pids := make([]int, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || exclude[pid] {
			continue
		}
		pids = append(pids, pid)
	}
	return pids
}

func killProcess(pid int) {
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func killReferencing(target string, exclude map[int]bool) int {
	killed := 0
	for _, pid := range listPIDs(exclude) {
		if pidReferences(pid, target) {
			killProcess(pid)
			killed++
		}
	}
	return killed
}

func processUID(pid int) (uint32, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			return 0, false
		}
		v, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			return 0, false
		}
		return uint32(v), true
	}
	return 0, false
}

func killUID(uid uint32, exclude map[int]bool) int {
	killed := 0
	for _, pid := range listPIDs(exclude) {
		if got, ok := processUID(pid); ok && got == uid {
			killProcess(pid)
			killed++
		}
	}
	return killed
}
