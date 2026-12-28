package host

import (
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
