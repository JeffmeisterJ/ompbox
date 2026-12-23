package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"omp-sandbox/internal/control"
	"omp-sandbox/internal/guest"
	"omp-sandbox/internal/host"
	"omp-sandbox/internal/paths"
	"omp-sandbox/internal/policy"
	"omp-sandbox/internal/protocol"
	"omp-sandbox/internal/store"
	"omp-sandbox/internal/tui"
)

type exitCodeError int

func (e exitCodeError) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

func main() {
	if err := run(); err != nil {
		var ec exitCodeError
		if errors.As(err, &ec) {
			os.Exit(int(ec))
		}
		var ge guest.ExitStatusError
		if errors.As(err, &ge) {
			os.Exit(int(ge))
		}
		fmt.Fprintf(os.Stderr, "omp-sandbox: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "guest":
			return guest.Run(args[1:])
		case "netproxy":
			return guest.RunNetProxy()
		case "__omp-client":
			return guest.RunOMPClient()
		case "__omp-session-daemon":
			return guest.RunOMPSessionDaemon()
		case "__supervise":
			return supervise(args[1:])
		case "__bridge":
			return bridge(args[1:])
		case "__connect-service":
			return connectService(args[1:])
		case "policy":
			if len(args) != 2 {
				return errors.New("usage: omp-sandbox policy NAME")
			}
			return policyCommand(args[1])
		case "attach":
			return attachCommand(args[1:])
		case "exec":
			return execCommand(args[1:])
		case "doctor":
			return doctorCommand()
		case "version", "--version", "-V":
			fmt.Println(paths.Version())
			return nil
		case "help", "--help", "-h":
			usage()
			return nil
		default:
			return fmt.Errorf("unknown command %q (run omp-sandbox help)", args[0])
		}
	}
	dataRoot := paths.DataRoot()
	runtimeRoot, err := paths.RuntimeRoot()
	if err != nil {
		return err
	}
	return tui.Run(dataRoot, runtimeRoot)
}

func usage() {
	fmt.Fprintln(os.Stderr, `omp-sandbox: live-configurable rootless QEMU sandbox for omp

Usage:
  omp-sandbox                          open the manager TUI
  omp-sandbox policy NAME              open the policy TUI for an instance
  omp-sandbox attach NAME [--workspace SHARE]
  omp-sandbox exec NAME -- COMMAND...
  omp-sandbox doctor                   check host prerequisites and guest image
  omp-sandbox version

The supervisor is on demand and exits when its VM is stopped and the last
client disconnects. No systemd unit or privileged helper is used on the host.`)
}

func rootsForSupervisor() (string, string, error) {
	dataRoot := os.Getenv("OMP_SANDBOX_DATA_ROOT")
	if dataRoot == "" {
		dataRoot = paths.DataRoot()
	}
	runtimeRoot := os.Getenv("OMP_SANDBOX_RUNTIME_ROOT")
	if runtimeRoot == "" {
		var err error
		runtimeRoot, err = paths.RuntimeRoot()
		if err != nil {
			return "", "", err
		}
	}
	return filepath.Clean(dataRoot), filepath.Clean(runtimeRoot), nil
}

func supervise(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: omp-sandbox __supervise NAME")
	}
	dataRoot, runtimeRoot, err := rootsForSupervisor()
	if err != nil {
		return err
	}
	sup, err := host.NewSupervisor(host.NewSupervisorParams{DataRoot: dataRoot, RuntimeRoot: runtimeRoot, Name: args[0]})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return sup.Run(ctx)
}

func policyCommand(name string) error {
	dataRoot := paths.DataRoot()
	runtimeRoot, err := paths.RuntimeRoot()
	if err != nil {
		return err
	}
	if !store.InstanceExists(dataRoot, name) {
		return fmt.Errorf("instance %q not found", name)
	}
	return tui.RunPolicy(dataRoot, runtimeRoot, name)
}

func attachCommand(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: omp-sandbox attach NAME [--workspace SHARE]")
	}
	name := args[0]
	workspace := ""
	rest := args[1:]
	for len(rest) > 0 {
		switch {
		case rest[0] == "--workspace" && len(rest) >= 2:
			workspace = rest[1]
			rest = rest[2:]
		case strings.HasPrefix(rest[0], "--workspace="):
			workspace = strings.TrimPrefix(rest[0], "--workspace=")
			rest = rest[1:]
		default:
			return fmt.Errorf("unexpected attach argument %q", rest[0])
		}
	}
	dataRoot, runtimeRoot, err := rootsForSupervisor()
	if err != nil {
		return err
	}
	snap, err := startForSession(name, dataRoot, runtimeRoot)
	if err != nil {
		return err
	}
	dir, err := workspaceDir(snap.Policy, workspace)
	if err != nil {
		return err
	}
	return runSSH(name, dataRoot, runtimeRoot, dir, true, []string{"omp"})
}

func execCommand(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: omp-sandbox exec NAME -- COMMAND...")
	}
	name := args[0]
	if args[1] != "--" {
		return errors.New("exec requires -- before the command")
	}
	argv := args[2:]
	if len(argv) == 0 {
		return errors.New("exec requires a command after --")
	}
	dataRoot, runtimeRoot, err := rootsForSupervisor()
	if err != nil {
		return err
	}
	snap, err := startForSession(name, dataRoot, runtimeRoot)
	if err != nil {
		return err
	}
	dir, err := workspaceDir(snap.Policy, "")
	if err != nil {
		return err
	}
	return runSSH(name, dataRoot, runtimeRoot, dir, false, argv)
}

func startForSession(name, dataRoot, runtimeRoot string) (*protocol.Snapshot, error) {
	if err := store.ValidateInstanceName(name); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	resp, err := control.RequestOnce(ctx, dataRoot, runtimeRoot, name, protocol.MethodStart, nil, 10*time.Minute)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return resp.Snapshot, errors.New(resp.Error)
	}
	if resp.Snapshot == nil {
		return nil, errors.New("supervisor returned no snapshot after start")
	}
	return resp.Snapshot, nil
}

// workspaceDir selects the remote working directory. A named workspace must
// exist in policy; with no name, exactly one policy share selects that share.
func workspaceDir(p policy.Policy, requested string) (string, error) {
	if requested != "" {
		for _, s := range p.Shares {
			if s.Name == requested {
				return "/mnt/omp/" + requested, nil
			}
		}
		return "", fmt.Errorf("workspace %q is not a policy share", requested)
	}
	if len(p.Shares) == 1 {
		return "/mnt/omp/" + p.Shares[0].Name, nil
	}
	return "$HOME", nil
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

const proxyEnvPrefix = "export HTTP_PROXY=http://10.0.2.100:3128 HTTPS_PROXY=http://10.0.2.100:3128 http_proxy=http://10.0.2.100:3128 https_proxy=http://10.0.2.100:3128 NO_PROXY=localhost,127.0.0.1,10.0.2.100 no_proxy=localhost,127.0.0.1,10.0.2.100; "

func runSSH(name, dataRoot, runtimeRoot, dir string, interactive bool, argv []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	key := paths.KeyPath(dataRoot, name)
	known := paths.KnownHostsPath(dataRoot, name)
	if _, err := os.Stat(known); errors.Is(err, os.ErrNotExist) {
		f, err := os.OpenFile(known, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_ = f.Close()
		_ = os.Chmod(known, 0o600)
	}
	proxyCmd := shellQuote(exe) + " __bridge " + shellQuote(name)
	if dir == "$HOME" {
		dir = `"$HOME"`
	}
	remote := proxyEnvPrefix + "cd " + dir + " && exec "
	if interactive {
		remote += shellQuote("/usr/local/libexec/omp-sandbox") + " __omp-client"
	} else {
		parts := make([]string, len(argv))
		for i, a := range argv {
			parts[i] = shellQuote(a)
		}
		remote += strings.Join(parts, " ")
	}
	host := "omp-sandbox-" + name
	sshArgs := []string{
		"-i", key,
		"-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + known,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "LogLevel=ERROR",
		"-o", "ProxyCommand=" + proxyCmd,
		"-o", "HostName=" + host,
		"-o", "User=omp",
	}
	if interactive {
		sshArgs = append(sshArgs, "-t")
	} else {
		sshArgs = append(sshArgs, "-T")
	}
	sshArgs = append(sshArgs, host, remote)
	cmd := exec.Command("ssh", sshArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(),
		"OMP_SANDBOX_DATA_ROOT="+dataRoot,
		"OMP_SANDBOX_RUNTIME_ROOT="+runtimeRoot,
	)
	err = cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return exitCodeError(ee.ExitCode())
		}
		return err
	}
	return nil
}

func bridge(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: omp-sandbox __bridge NAME")
	}
	dataRoot, runtimeRoot, err := rootsForSupervisor()
	if err != nil {
		return err
	}
	_ = dataRoot
	name := args[0]
	if err := store.ValidateInstanceName(name); err != nil {
		return err
	}
	return bridgeSocket(paths.SSHSocket(runtimeRoot, name), "SSH hostfwd")
}

func connectService(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: omp-sandbox __connect-service NAME egress|dns")
	}
	name, kind := args[0], args[1]
	if err := store.ValidateInstanceName(name); err != nil {
		return err
	}
	_, runtimeRoot, err := rootsForSupervisor()
	if err != nil {
		return err
	}
	var sock string
	switch kind {
	case "egress":
		sock = paths.EgressSocket(runtimeRoot, name)
	case "dns":
		sock = paths.DNSSocket(runtimeRoot, name)
	default:
		return fmt.Errorf("unknown service %q", kind)
	}
	return bridgeSocket(sock, kind)
}

func bridgeSocket(sock, label string) error {
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return fmt.Errorf("connect %s socket: %w", label, err)
	}
	defer conn.Close()
	// Guestfwd/SSH ProxyCommand stdin is the byte stream from the client;
	// stdout returns bytes from the host-side socket.
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(conn, os.Stdin)
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(os.Stdout, conn)
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	_ = conn.Close()
	return nil
}

type checkResult struct {
	Name string
	OK   bool
	Info string
}

func doctorCommand() error {
	dataRoot := paths.DataRoot()
	var checks []checkResult
	add := func(name string, ok bool, info string) {
		checks = append(checks, checkResult{Name: name, OK: ok, Info: info})
	}
	// KVM access.
	kvmOK := false
	kvmInfo := ""
	if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err != nil {
		kvmInfo = err.Error()
	} else {
		f.Close()
		kvmOK = true
		kvmInfo = "/dev/kvm readable and writable"
	}
	add("KVM", kvmOK, kvmInfo)

	qemu := os.Getenv("OMP_SANDBOX_QEMU")
	if qemu == "" {
		qemu, _ = exec.LookPath("qemu-system-x86_64")
	}
	qemuOK := false
	qemuInfo := "not found"
	if qemu != "" {
		out, err := exec.Command(qemu, "--version").CombinedOutput()
		if err != nil {
			qemuInfo = err.Error()
		} else {
			qemuInfo = strings.TrimSpace(firstLine(string(out)))
			// Verify the required hotplug device models are compiled in.
			okDevices := true
			for _, dev := range []string{"vhost-user-fs-pci", "usb-host", "qemu-xhci"} {
				dout, derr := exec.Command(qemu, "-device", dev+",help").CombinedOutput()
				if derr != nil && len(dout) == 0 {
					okDevices = false
					qemuInfo += "; device " + dev + " unavailable"
				}
			}
			qemuOK = okDevices
		}
	}
	add("QEMU with vhost-user-fs-pci/usb-host/qemu-xhci", qemuOK, qemuInfo)

	vf := os.Getenv("OMP_SANDBOX_VIRTIOFSD")
	if vf == "" {
		for _, candidate := range []string{"/usr/libexec/virtiofsd", "/usr/lib/virtiofsd"} {
			if _, err := os.Stat(candidate); err == nil {
				vf = candidate
				break
			}
		}
		if vf == "" {
			vf, _ = exec.LookPath("virtiofsd")
		}
	}
	vfOK := false
	vfInfo := "not found"
	if vf != "" {
		out, _ := exec.Command(vf, "--help").CombinedOutput()
		help := string(out)
		vfOK = strings.Contains(help, "--sandbox") && strings.Contains(help, "--readonly") && strings.Contains(help, "--socket-path")
		if vfOK {
			vfInfo = vf + " supports --sandbox=namespace, --readonly, --socket-path"
		} else {
			vfInfo = vf + " lacks required --sandbox/--readonly/--socket-path options"
		}
	}
	add("virtiofsd", vfOK, vfInfo)

	mk := false
	mkInfo := "not found"
	if p, err := exec.LookPath("mkisofs"); err == nil {
		out, _ := exec.Command(p, "--version").CombinedOutput()
		mk = true
		mkInfo = p + " " + strings.TrimSpace(firstLine(string(out)))
	}
	add("mkisofs", mk, mkInfo)

	sshPath, sshErr := exec.LookPath("ssh")
	sshInfo := "not found"
	if sshErr == nil {
		out, _ := exec.Command(sshPath, "-V").CombinedOutput()
		sshInfo = sshPath + " " + strings.TrimSpace(firstLine(string(out)))
	}
	add("OpenSSH client", sshErr == nil, sshInfo)

	image := paths.GuestImage(dataRoot)
	manifestPath := paths.ImageManifest(dataRoot)
	imageOK := false
	imageInfo := "not found"
	var manifest map[string]any
	if b, err := os.ReadFile(manifestPath); err == nil {
		if json.Unmarshal(b, &manifest) != nil {
			imageInfo = "manifest is invalid JSON"
		}
	} else {
		manifestPath = ""
	}
	if fi, err := os.Stat(image); err != nil {
		imageInfo = err.Error()
	} else {
		imageInfo = fmt.Sprintf("%s (%d bytes)", image, fi.Size())
		if manifestPath != "" {
			if expected, _ := manifest["image_sha256"].(string); expected != "" {
				sum, serr := sha256File(image)
				if serr != nil {
					imageInfo = "hashing image: " + serr.Error()
				} else if sum != strings.ToLower(expected) {
					imageInfo = "image checksum does not match manifest"
				} else {
					imageOK = true
					imageInfo += "; manifest checksum verified"
				}
			} else {
				imageInfo += "; manifest lacks image_sha256"
			}
		}
	}
	add("Guest image and manifest", imageOK, imageInfo)

	var failed int
	for _, c := range checks {
		status := "PASS"
		if !c.OK {
			status = "FAIL"
			failed++
		}
		fmt.Printf("%s  %-45s %s\n", status, c.Name, c.Info)
	}
	if failed > 0 {
		return fmt.Errorf("%d doctor check(s) failed", failed)
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
