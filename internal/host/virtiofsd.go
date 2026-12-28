package host

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func virtiofsdCandidates() []string {
	var out []string
	if vf := os.Getenv("OMPBOX_VIRTIOFSD"); vf != "" {
		out = append(out, vf)
	}
	if vf, err := exec.LookPath("virtiofsd"); err == nil {
		out = append(out, vf)
	}
	for _, candidate := range []string{"/usr/libexec/virtiofsd", "/usr/lib/virtiofsd"} {
		if _, err := os.Stat(candidate); err == nil {
			out = append(out, candidate)
		}
	}
	return out
}

func virtiofsdSupported(path string) bool {
	out, err := exec.Command(path, "--help").CombinedOutput()
	if err != nil && len(out) == 0 {
		return false
	}
	help := string(out)
	return strings.Contains(help, "--sandbox") && strings.Contains(help, "--readonly") && strings.Contains(help, "--socket-path")
}

func LocateVirtiofsd() string {
	candidates := virtiofsdCandidates()
	for _, candidate := range candidates {
		if virtiofsdSupported(candidate) {
			return candidate
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return ""
}

func virtiofsdIDMapArgs(uid, gid int) []string {
	var args []string
	if _, err := exec.LookPath("newuidmap"); err == nil {
		args = append(args, "--uid-map", fmt.Sprintf(":%d:%d:1:", uid, uid))
	}
	if _, err := exec.LookPath("newgidmap"); err == nil {
		args = append(args, "--gid-map", fmt.Sprintf(":%d:%d:1:", gid, gid))
	}
	return args
}

func virtiofsdCommand(path string, args []string) *exec.Cmd {
	if aaExec, err := exec.LookPath("aa-exec"); err == nil {
		if exec.Command(aaExec, "-p", "virtiofsd", "--", "/bin/true").Run() == nil {
			aaArgs := append([]string{"-p", "virtiofsd", "--", path}, args...)
			return exec.Command(aaExec, aaArgs...)
		}
	}
	return exec.Command(path, args...)
}
