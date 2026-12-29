package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ompbox/internal/paths"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
	"ompbox/internal/qga"
	"ompbox/internal/qmp"
	"ompbox/internal/usb"
)

const (
	maxShareSlots = 16
	maxUSBDevices = 8
	guestBinary   = "/usr/local/libexec/ompbox"
)

type ShareState struct {
	Name   string
	Source string
	Mode   policy.Mode
}

type USBState struct {
	Port string
	Bus  int
	Dev  int
}

// VMBackend is the host virtualization boundary. Supervisor mutation ordering
// can be tested with a fake; Engine is the real QMP/QGA/virtiofsd implementation.
type VMBackend interface {
	Start(ctx context.Context, spec protocol.InstanceSpec, p policy.Policy, gen uint64) (int, time.Time, error)
	Stop(ctx context.Context, p policy.Policy, gen uint64) error
	CleanupAfterExit(p policy.Policy, gen uint64)
	Running() bool
	QemuPID() int
	SetNetworkPolicy(p policy.Policy, gen uint64)
	PortForwardStates(p policy.Policy) []PortForwardState
	ActiveFlows() int
	RuleFlowCount(id string) int
	ActiveShares() []ShareState
	MountShare(ctx context.Context, s policy.Share) error
	RevokeShare(ctx context.Context, name string) error
	ReadGuestFile(ctx context.Context, path string) ([]byte, error)
	ReadGuestFileOptional(ctx context.Context, path string) ([]byte, bool, error)
	ScanUSB() ([]usb.Device, error)
	ActiveUSB() []USBState
	AttachUSB(ctx context.Context, d usb.Device) error
	DetachUSB(ctx context.Context, port string) error
}

type qemuProc struct {
	cmd  *exec.Cmd
	pid  int
	done chan struct{}
	mu   sync.Mutex
	err  error
}

func (p *qemuProc) waitErr() error {
	select {
	case <-p.done:
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.err
	default:
		return nil
	}
}

type activeShare struct {
	share     policy.Share
	slot      int
	chardevID string
	deviceID  string
	tag       string
	socket    string
	cmd       *exec.Cmd
	procDone  chan struct{}
}

type activeUSB struct {
	port     string
	bus      int
	dev      int
	deviceID string
	slot     int
}

// Engine implements VMBackend using QEMU, QMP, QGA, and virtiofsd.
type Engine struct {
	runtimeRoot string
	dataRoot    string
	name        string
	virtiofsd   string
	qemu        string

	proc         *qemuProc
	started      time.Time
	qmp          *qmp.Client
	qga          *qga.Client
	egress       *Egress
	sshProxyLn   net.Listener
	sshProxyPath string

	forwardMu             sync.Mutex
	portForwards          map[int]*portForwardListener
	portForwardErrors     map[int]string
	portForwardSSHCommand func(context.Context, string, ...string) *exec.Cmd

	shares       map[string]*activeShare
	usbByPort    map[string]*activeUSB
	badShareSlot map[int]bool
	nextChardev  int
	nextDeviceID int
	nextUSBID    int

	policyMu sync.RWMutex
	policy   policy.Policy
	gen      uint64
}

func NewEngine(dataRoot, runtimeRoot, name string) *Engine {
	vf := LocateVirtiofsd()
	qe := os.Getenv("OMPBOX_QEMU")
	if qe == "" {
		qe, _ = exec.LookPath("qemu-system-x86_64")
	}
	return &Engine{
		runtimeRoot:       runtimeRoot,
		dataRoot:          dataRoot,
		name:              name,
		virtiofsd:         vf,
		qemu:              qe,
		egress:            NewEgress(nil, nil),
		shares:            make(map[string]*activeShare),
		usbByPort:         make(map[string]*activeUSB),
		badShareSlot:      make(map[int]bool),
		portForwards:      make(map[int]*portForwardListener),
		portForwardErrors: make(map[int]string),
	}
}

func (e *Engine) Running() bool {
	if e.proc == nil {
		return false
	}
	select {
	case <-e.proc.done:
		return false
	default:
		return true
	}
}

func (e *Engine) QemuPID() int {
	if !e.Running() || e.proc == nil {
		return 0
	}
	return e.proc.pid
}

func (e *Engine) SetNetworkPolicy(p policy.Policy, gen uint64) {
	e.policyMu.Lock()
	e.policy = p.Clone()
	e.gen = gen
	e.policyMu.Unlock()
	e.egress.SetPolicy(p, gen)
	e.reconcilePortForwards()
}

func (e *Engine) ActiveFlows() int            { return e.egress.ActiveFlows() }
func (e *Engine) RuleFlowCount(id string) int { return e.egress.RuleFlowCount(id) }

func (e *Engine) ActiveShares() []ShareState {
	out := make([]ShareState, 0, len(e.shares))
	for _, a := range e.shares {
		out = append(out, ShareState{Name: a.share.Name, Source: a.share.Source, Mode: a.share.Mode})
	}
	return out
}

func (e *Engine) ActiveUSB() []USBState {
	out := make([]USBState, 0, len(e.usbByPort))
	for _, a := range e.usbByPort {
		out = append(out, USBState{Port: a.port, Bus: a.bus, Dev: a.dev})
	}
	return out
}

func (e *Engine) ScanUSB() ([]usb.Device, error) {
	return usb.Scan("")
}

func (e *Engine) Start(ctx context.Context, spec protocol.InstanceSpec, p policy.Policy, gen uint64) (int, time.Time, error) {
	if e.Running() {
		return e.proc.pid, e.started, nil
	}
	if e.qemu == "" {
		return 0, time.Time{}, errors.New("qemu-system-x86_64 not found")
	}
	if e.virtiofsd == "" {
		return 0, time.Time{}, errors.New("virtiofsd not found")
	}
	rtDir := paths.RuntimeInstanceDir(e.runtimeRoot, e.name)
	if _, err := os.Stat(rtDir); err != nil {
		return 0, time.Time{}, fmt.Errorf("runtime directory: %w", err)
	}
	e.SetNetworkPolicy(p, gen)
	egressSock := paths.EgressSocket(e.runtimeRoot, e.name)
	dnsSock := paths.DNSSocket(e.runtimeRoot, e.name)
	if err := e.egress.Start(egressSock, dnsSock); err != nil {
		return 0, time.Time{}, fmt.Errorf("start host egress listeners: %w", err)
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = e.Stop(context.Background(), p, gen)
		}
	}()

	for _, path := range []string{paths.QMPSocket(e.runtimeRoot, e.name), paths.QGASocket(e.runtimeRoot, e.name), paths.SSHSocket(e.runtimeRoot, e.name)} {
		_ = os.Remove(path)
	}
	sshPort, err := reserveLoopbackPort()
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("reserve loopback SSH port: %w", err)
	}
	sshPath := paths.SSHSocket(e.runtimeRoot, e.name)
	sshLn, err := startUnixTCPProxy(sshPath, fmt.Sprintf("127.0.0.1:%d", sshPort))
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("start SSH socket bridge: %w", err)
	}
	e.sshProxyLn = sshLn
	e.sshProxyPath = sshPath
	logPath := filepath.Join(paths.InstanceDir(e.dataRoot, e.name), "qemu.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, time.Time{}, err
	}
	devNull, _ := os.Open(os.DevNull)
	args := []string{
		"-enable-kvm", "-machine", "q35", "-cpu", "host",
		"-m", strconv.Itoa(spec.MemoryMiB), "-smp", strconv.Itoa(spec.VCPUs),
		"-object", fmt.Sprintf("memory-backend-memfd,id=mem0,size=%dM,share=on", spec.MemoryMiB),
		"-numa", "node,memdev=mem0",
		"-nodefaults", "-no-user-config", "-no-reboot", "-display", "none", "-vga", "std",
		"-name", "ompbox-" + e.name,
		"-drive", "file=" + paths.OverlayPath(e.dataRoot, e.name) + ",if=virtio,format=qcow2",
		"-drive", "file=" + paths.SeedISOPath(e.dataRoot, e.name) + ",media=cdrom,readonly=on,format=raw",
		"-serial", "file:" + filepath.Join(paths.InstanceDir(e.dataRoot, e.name), "serial.log"),
		"-qmp", "unix:" + paths.QMPSocket(e.runtimeRoot, e.name) + ",server=on,wait=off",
		"-chardev", "socket,id=qga,path=" + paths.QGASocket(e.runtimeRoot, e.name) + ",server=on,wait=off",
		"-device", "virtio-serial-pci,id=vser0",
		"-device", "virtserialport,bus=vser0.0,chardev=qga,name=org.qemu.guest_agent.0",
		"-device", "qemu-xhci,id=usb0",
		"-netdev", qemuUserNetArg(e, sshPort),
		"-device", "virtio-net-pci,netdev=net0",
	}
	for i := range maxShareSlots {
		args = append(args, "-device", fmt.Sprintf("pcie-root-port,id=fsrp%d,chassis=%d", i, i+1))
	}
	cmd := exec.Command(e.qemu, args...)
	cmd.Env = append(os.Environ(),
		"OMPBOX_DATA_ROOT="+e.dataRoot,
		"OMPBOX_RUNTIME_ROOT="+e.runtimeRoot,
	)
	cmd.Stdin = devNull
	cmd.Stdout = logf
	cmd.Stderr = logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = logf.Close()
		if devNull != nil {
			_ = devNull.Close()
		}
		return 0, time.Time{}, fmt.Errorf("start QEMU: %w", err)
	}
	proc := &qemuProc{cmd: cmd, pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		proc.mu.Lock()
		proc.err = err
		proc.mu.Unlock()
		close(proc.done)
	}()
	e.proc = proc
	if devNull != nil {
		_ = devNull.Close()
	}
	_ = logf.Close()

	// Connect QMP.
	var qc *qmp.Client
	qmpDeadline := time.Now().Add(20 * time.Second)
	for {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		c, err := qmp.Connect(cctx, paths.QMPSocket(e.runtimeRoot, e.name))
		cancel()
		if err == nil {
			qc = c
			break
		}
		if time.Now().After(qmpDeadline) || !e.Running() {
			msg := fmt.Errorf("connect QMP: %w (%v)", err, proc.waitErr())
			if tail := readFileTail(logPath, 4096); tail != "" {
				msg = fmt.Errorf("%w; QEMU log: %s", msg, tail)
			}
			return 0, time.Time{}, msg
		}
		select {
		case <-ctx.Done():
			return 0, time.Time{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	e.qmp = qc

	// Wait for QGA and cloud-init completion.
	qa := qga.New(paths.QGASocket(e.runtimeRoot, e.name))
	e.qga = qa
	bootTimeout := 300 * time.Second
	if v := os.Getenv("OMPBOX_BOOT_TIMEOUT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			bootTimeout = time.Duration(n) * time.Second
		}
	}
	waitCtx, waitCancel := context.WithCancel(ctx)
	readyCh := make(chan error, 1)
	go func() { readyCh <- qa.WaitReady(waitCtx, bootTimeout) }()
	select {
	case err := <-readyCh:
		waitCancel()
		if err != nil {
			return 0, time.Time{}, err
		}
	case <-proc.done:
		waitCancel()
		return 0, time.Time{}, fmt.Errorf("QEMU exited before guest agent became ready: %v", proc.waitErr())
	case <-ctx.Done():
		waitCancel()
		return 0, time.Time{}, ctx.Err()
	}
	if err := e.waitCloudInit(ctx, bootTimeout); err != nil {
		return 0, time.Time{}, err
	}
	if err := e.waitGuestNetworkReady(ctx); err != nil {
		return 0, time.Time{}, err
	}
	_ = os.Chmod(paths.QGASocket(e.runtimeRoot, e.name), 0o600)
	_ = os.Chmod(paths.QMPSocket(e.runtimeRoot, e.name), 0o600)
	e.started = time.Now()
	e.reconcilePortForwards()
	cleanupOnErr = false
	return proc.pid, e.started, nil
}

// qemuUserNetArg builds the user-netdev argument. libslirp's chardev guestfwd
// is a single shared stream for QEMU's lifetime, so each guest TCP connection
// instead spawns a tiny host-side relay helper that connects to our mode-0600
// proxy or DNS Unix socket. All policy still lives in the supervisor.
//
// QEMU 8.2 does not support Unix-socket hostfwd, so the SSH hostfwd binds an
// ephemeral loopback TCP port that is bridged to the private Unix socket.
func qemuUserNetArg(e *Engine, sshPort int) string {
	exe, err := os.Executable()
	if err != nil {
		exe = "/proc/self/exe"
	}
	egressCmd := "/bin/sh -c " + qemuShellQuote(qemuShellQuote(exe)+" __connect-service "+qemuShellQuote(e.name)+" egress")
	dnsCmd := "/bin/sh -c " + qemuShellQuote(qemuShellQuote(exe)+" __connect-service "+qemuShellQuote(e.name)+" dns")
	parts := []string{
		"user", "id=net0", "restrict=on", "ipv6=off",
		"guestfwd=tcp:10.0.2.100:3128-cmd:" + egressCmd,
		"guestfwd=tcp:10.0.2.100:5353-cmd:" + dnsCmd,
		"hostfwd=tcp:127.0.0.1:" + strconv.Itoa(sshPort) + "-:22",
	}
	for i := range parts {
		parts[i] = qemuOptionEscape(parts[i])
	}
	return strings.Join(parts, ",")
}

func reserveLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("unexpected loopback listener address")
	}
	return addr.Port, nil
}

func startUnixTCPProxy(path, target string) (net.Listener, error) {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go proxyUnixToTCP(conn, target)
		}
	}()
	return ln, nil
}

func proxyUnixToTCP(conn net.Conn, target string) {
	defer conn.Close()
	upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, conn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, upstream)
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func readFileTail(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	offset := fi.Size() - maxBytes
	if offset < 0 {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return ""
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return ""
	}
	tail := strings.TrimSpace(string(b))
	if offset > 0 {
		if i := strings.IndexByte(tail, '\n'); i >= 0 && i+1 < len(tail) {
			tail = tail[i+1:]
		}
	}
	return tail
}

func (e *Engine) stopSSHProxy() {
	if e.sshProxyLn != nil {
		_ = e.sshProxyLn.Close()
		e.sshProxyLn = nil
	}
	if e.sshProxyPath != "" {
		_ = os.Remove(e.sshProxyPath)
		e.sshProxyPath = ""
	}
}

func qemuShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func qemuOptionEscape(s string) string {
	return strings.ReplaceAll(s, ",", ",,")
}

func (e *Engine) waitCloudInit(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		code, _, stderr, err := e.qga.Exec(cctx, "/bin/sh", []string{"-c", "test -f /var/lib/cloud/instance/boot-finished"}, 4*time.Second)
		cancel()
		if err == nil && code == 0 {
			return nil
		}
		if !e.Running() {
			return fmt.Errorf("QEMU exited during boot: %v", e.proc.waitErr())
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("guest cloud-init did not finish: err=%v code=%d stderr=%s", err, code, strings.TrimSpace(string(stderr)))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// waitGuestNetworkReady waits for the guest oneshot that installs nftables and
// writes the static resolver config. This is not the security boundary, but a
// failed guest unit would break transparent proxying and DNS for omp.
func (e *Engine) waitGuestNetworkReady(ctx context.Context) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		code, _, stderr, err := e.qga.Exec(cctx, "/bin/sh", []string{"-c", "test -f /run/ompbox-net.ready"}, 4*time.Second)
		cancel()
		if err == nil && code == 0 {
			return nil
		}
		if !e.Running() {
			return fmt.Errorf("QEMU exited while waiting for guest network setup: %v", e.proc.waitErr())
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("guest network setup did not become ready: err=%v code=%d stderr=%s", err, code, strings.TrimSpace(string(stderr)))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (e *Engine) openChildLog() (*os.File, error) {
	return os.OpenFile(filepath.Join(paths.InstanceDir(e.dataRoot, e.name), "helpers.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

func (e *Engine) freeShareSlot() (int, error) {
	used := make(map[int]bool)
	for _, a := range e.shares {
		used[a.slot] = true
	}
	for i := 0; i < maxShareSlots; i++ {
		if !used[i] && !e.badShareSlot[i] {
			return i, nil
		}
	}
	return -1, fmt.Errorf("no free filesystem device slot (limit %d)", maxShareSlots)
}

func (e *Engine) MountShare(ctx context.Context, s policy.Share) error {
	if !e.Running() {
		return errors.New("VM is not running")
	}
	if a, ok := e.shares[s.Name]; ok {
		if a.share.Source == s.Source && a.share.Mode == s.Mode {
			return nil
		}
		if err := e.RevokeShare(ctx, s.Name); err != nil {
			return err
		}
	}
	slot, err := e.freeShareSlot()
	if err != nil {
		return err
	}
	if e.virtiofsd == "" {
		return errors.New("virtiofsd not found")
	}
	sock := paths.ShareSocket(e.runtimeRoot, e.name, slot)
	_ = os.Remove(sock)
	args := []string{"--shared-dir", s.Source, "--socket-path", sock, "--sandbox=namespace", "--cache=auto"}
	args = append(args, virtiofsdIDMapArgs(os.Geteuid(), os.Getegid())...)
	if s.Mode == policy.RO {
		args = append(args, "--readonly")
	}
	cmd := virtiofsdCommand(e.virtiofsd, args)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	logf, err := e.openChildLog()
	if err != nil {
		return err
	}
	devNull, _ := os.Open(os.DevNull)
	cmd.Stdin = devNull
	cmd.Stdout = logf
	cmd.Stderr = logf
	if err := cmd.Start(); err != nil {
		_ = logf.Close()
		if devNull != nil {
			_ = devNull.Close()
		}
		return fmt.Errorf("start virtiofsd: %w", err)
	}
	if devNull != nil {
		_ = devNull.Close()
	}
	_ = logf.Close()
	procDone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(procDone)
	}()
	// Wait for virtiofsd's listening socket.
	sockDeadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		select {
		case <-procDone:
			return fmt.Errorf("virtiofsd exited before creating socket")
		default:
		}
		if time.Now().After(sockDeadline) {
			killCmd(cmd, procDone)
			_ = os.Remove(sock)
			return fmt.Errorf("timed out waiting for virtiofsd socket")
		}
		time.Sleep(30 * time.Millisecond)
	}
	_ = os.Chmod(sock, 0o600)
	e.nextChardev++
	e.nextDeviceID++
	chardevID := fmt.Sprintf("fschar%d", e.nextChardev)
	deviceID := fmt.Sprintf("fsdev%d", e.nextDeviceID)
	tag := "omp-" + s.Name
	if len(tag) > 36 {
		tag = tag[:36]
	}
	cleanupBackend := func(markBad bool) {
		e.cleanupShareBackend(ctx, slot, chardevID, deviceID, cmd, procDone, sock, devNull)
		if markBad {
			e.badShareSlot[slot] = true
		}
	}
	// Add QEMU socket chardev. Retry connection races while virtiofsd starts.
	var chErr error
	chDeadline := time.Now().Add(5 * time.Second)
	for {
		_, chErr = e.qmp.Execute(ctx, "chardev-add", map[string]any{
			"id": chardevID,
			"backend": map[string]any{
				"type": "socket",
				"data": map[string]any{
					"server": false,
					"addr": map[string]any{
						"type": "unix",
						"data": map[string]any{"path": sock},
					},
				},
			},
		})
		if chErr == nil {
			break
		}
		if time.Now().After(chDeadline) || !e.Running() {
			cleanupBackend(false)
			return fmt.Errorf("QMP chardev-add: %w", chErr)
		}
		time.Sleep(75 * time.Millisecond)
	}
	_, devErr := e.qmp.Execute(ctx, "device_add", map[string]any{
		"driver":  "vhost-user-fs-pci",
		"id":      deviceID,
		"chardev": chardevID,
		"tag":     tag,
		"bus":     fmt.Sprintf("fsrp%d", slot),
	})
	if devErr != nil {
		// A failed device_add can still have created a chardev; retry cleanup.
		for i := 0; i < 3; i++ {
			if _, err := e.qmp.Execute(ctx, "chardev-remove", map[string]any{"id": chardevID}); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		killCmd(cmd, procDone)
		_ = os.Remove(sock)
		return fmt.Errorf("QMP device_add vhost-user-fs-pci: %w", devErr)
	}
	// Ask the guest root helper to mount and verify the tag.
	mctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	code, stdout, stderr, gerr := e.qga.Exec(mctx, guestBinary, []string{"guest", "mount", tag, s.Name, string(s.Mode)}, 25*time.Second)
	cancel()
	if gerr != nil || code != 0 {
		// Roll back the guest side, then detach the backend and release the slot.
		rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _, _, _ = e.qga.Exec(rctx, guestBinary, []string{"guest", "revoke", s.Name}, 8*time.Second)
		rcancel()
		if detachErr := e.detachQMPDevice(ctx, deviceID); detachErr != nil {
			e.badShareSlot[slot] = true
		}
		_, _ = e.qmp.Execute(context.Background(), "chardev-remove", map[string]any{"id": chardevID})
		killCmd(cmd, procDone)
		_ = os.Remove(sock)
		if gerr != nil {
			return fmt.Errorf("guest mount %s: %w", s.Name, gerr)
		}
		return fmt.Errorf("guest mount %s failed (exit %d): %s%s", s.Name, code, strings.TrimSpace(string(stdout)), strings.TrimSpace(string(stderr)))
	}
	e.shares[s.Name] = &activeShare{
		share: s, slot: slot, chardevID: chardevID, deviceID: deviceID,
		tag: tag, socket: sock, cmd: cmd, procDone: procDone,
	}
	return nil
}

func (e *Engine) cleanupShareBackend(ctx context.Context, slot int, chardevID, deviceID string, cmd *exec.Cmd, procDone chan struct{}, sock string, nullFile *os.File) {
	if nullFile != nil {
		_ = nullFile.Close()
	}
	if e.qmp != nil {
		_ = e.detachQMPDevice(ctx, deviceID)
		_, _ = e.qmp.Execute(context.Background(), "chardev-remove", map[string]any{"id": chardevID})
	}
	killCmd(cmd, procDone)
	_ = os.Remove(sock)
}

func (e *Engine) detachQMPDevice(ctx context.Context, id string) error {
	if e.qmp == nil {
		return nil
	}
	mark := e.qmp.EventMark()
	_, err := e.qmp.Execute(ctx, "device_del", map[string]any{"id": id})
	if err != nil {
		return err
	}
	if err := e.qmp.DeviceDeleted(ctx, mark, id, 10*time.Second); err != nil {
		return err
	}
	return nil
}

func killCmd(cmd *exec.Cmd, done <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	select {
	case <-done:
		return
	default:
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
		return
	case <-time.After(3 * time.Second):
	}
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func (e *Engine) ReadGuestFileOptional(ctx context.Context, path string) ([]byte, bool, error) {
	if e.qga == nil {
		return nil, false, errors.New("guest agent not connected")
	}
	script := `if [ -f "$1" ]; then /bin/cat -- "$1"; else exit 3; fi`
	code, stdout, stderr, err := e.qga.Exec(ctx, "/bin/sh", []string{"-c", script, "ompbox", path}, 20*time.Second)
	if err != nil {
		return nil, false, fmt.Errorf("read guest file %s: %w", path, err)
	}
	if code == 3 {
		return nil, false, nil
	}
	if code != 0 {
		return nil, false, fmt.Errorf("read guest file %s failed (exit %d): %s", path, code, strings.TrimSpace(string(stderr)))
	}
	return stdout, true, nil
}

func (e *Engine) ReadGuestFile(ctx context.Context, path string) ([]byte, error) {
	if e.qga == nil {
		return nil, errors.New("guest agent not connected")
	}
	code, stdout, stderr, err := e.qga.Exec(ctx, "/bin/cat", []string{"--", path}, 20*time.Second)
	if err != nil {
		return nil, fmt.Errorf("read guest file %s: %w", path, err)
	}
	if code != 0 {
		return nil, fmt.Errorf("read guest file %s failed (exit %d): %s", path, code, strings.TrimSpace(string(stderr)))
	}
	return stdout, nil
}

func (e *Engine) RevokeShare(ctx context.Context, name string) error {
	a, ok := e.shares[name]
	if !ok {
		return nil
	}
	if !e.Running() || e.qmp == nil || e.qga == nil {
		killCmd(a.cmd, a.procDone)
		_ = os.Remove(a.socket)
		delete(e.shares, name)
		return nil
	}
	// Guest unmount/kill happens first; if it fails, the grant remains active
	// and is retried on the next mutation/start.
	mctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	code, stdout, stderr, err := e.qga.Exec(mctx, guestBinary, []string{"guest", "revoke", name}, 25*time.Second)
	cancel()
	if err != nil {
		return fmt.Errorf("guest revoke %s: %w", name, err)
	}
	if code != 0 {
		return fmt.Errorf("guest revoke %s failed (exit %d): %s%s", name, code, strings.TrimSpace(string(stdout)), strings.TrimSpace(string(stderr)))
	}
	if err := e.detachQMPDevice(ctx, a.deviceID); err != nil {
		return fmt.Errorf("detach filesystem device %s: %w", name, err)
	}
	_, _ = e.qmp.Execute(context.Background(), "chardev-remove", map[string]any{"id": a.chardevID})
	killCmd(a.cmd, a.procDone)
	_ = os.Remove(a.socket)
	_ = os.Remove(a.socket + ".pid")
	delete(e.shares, name)
	return nil
}

func (e *Engine) freeUSBSlot() (int, error) {
	used := make(map[int]bool)
	for _, a := range e.usbByPort {
		used[a.slot] = true
	}
	for i := 0; i < maxUSBDevices; i++ {
		if !used[i] {
			return i, nil
		}
	}
	return -1, fmt.Errorf("USB controller limit reached (%d devices)", maxUSBDevices)
}

func (e *Engine) AttachUSB(ctx context.Context, d usb.Device) error {
	if !e.Running() || e.qmp == nil {
		return errors.New("VM is not running")
	}
	if d.DevicePath != "" {
		f, err := os.OpenFile(d.DevicePath, os.O_RDWR, 0)
		if err != nil {
			uname := fmt.Sprintf("uid:%d", os.Geteuid())
			if u, uerr := user.Current(); uerr == nil && u.Username != "" {
				uname = u.Username
			}
			if errors.Is(err, os.ErrPermission) {
				return fmt.Errorf("EACCES opening host USB %s as supervisor user %s: %w; install scripts/80-ompbox-host-usb.rules or a uaccess rule for this user", d.DevicePath, uname, err)
			}
			return fmt.Errorf("cannot open host USB %s as supervisor user %s: %w", d.DevicePath, uname, err)
		}
		_ = f.Close()
	}
	if a, ok := e.usbByPort[d.Port]; ok {
		if a.bus == d.Bus && a.dev == d.Dev {
			return nil
		}
		if err := e.DetachUSB(ctx, d.Port); err != nil {
			return err
		}
	}
	slot, err := e.freeUSBSlot()
	if err != nil {
		return err
	}
	e.nextUSBID++
	deviceID := fmt.Sprintf("usbdev%d", e.nextUSBID)
	_, err = e.qmp.Execute(ctx, "device_add", map[string]any{
		"driver":    "usb-host",
		"id":        deviceID,
		"bus":       "usb0.0",
		"hostbus":   d.Bus,
		"hostaddr":  d.Dev,
		"vendorid":  hexToUint(d.Vendor),
		"productid": hexToUint(d.Product),
	})
	if err != nil {
		return fmt.Errorf("QMP device_add usb-host for %s: %w", d.DevicePath, err)
	}
	e.usbByPort[d.Port] = &activeUSB{port: d.Port, bus: d.Bus, dev: d.Dev, deviceID: deviceID, slot: slot}
	return nil
}

func hexToUint(s string) uint32 {
	n, _ := strconv.ParseUint(s, 16, 32)
	return uint32(n)
}

func (e *Engine) DetachUSB(ctx context.Context, port string) error {
	a, ok := e.usbByPort[port]
	if !ok {
		return nil
	}
	if e.qmp == nil || !e.Running() {
		delete(e.usbByPort, port)
		return nil
	}
	if err := e.detachQMPDevice(ctx, a.deviceID); err != nil {
		return fmt.Errorf("detach USB %s: %w", port, err)
	}
	delete(e.usbByPort, port)
	return nil
}

func (e *Engine) Stop(ctx context.Context, p policy.Policy, gen uint64) error {
	e.closeAllPortForwardListeners()
	if e.proc == nil {
		e.stopSSHProxy()
		e.egress.Stop()
		return nil
	}
	if e.Running() && e.qga != nil {
		// Best-effort guest unmount before QEMU shutdown.
		for name := range e.shares {
			uctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, _, _, _ = e.qga.Exec(uctx, guestBinary, []string{"guest", "revoke", name}, 4*time.Second)
			cancel()
		}
	}
	if e.Running() && e.qga != nil {
		// Flush guest page cache/filesystem state before the abrupt QMP quit;
		// otherwise recent files (including omp credentials) can be lost.
		sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
		scode, sout, serr, serror := e.qga.Exec(sctx, "/bin/sync", []string{}, 4*time.Second)
		scancel()
		if serror != nil || scode != 0 {
			fmt.Fprintf(os.Stderr, "ompbox supervisor: guest sync before stop failed: code=%d err=%v stdout=%s stderr=%s\n", scode, serror, strings.TrimSpace(string(sout)), strings.TrimSpace(string(serr)))
		}
	}
	if e.Running() && e.qmp != nil {
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, _ = e.qmp.Execute(qctx, "quit", nil)
		cancel()
	}
	select {
	case <-e.proc.done:
	case <-time.After(8 * time.Second):
		_ = syscall.Kill(-e.proc.pid, syscall.SIGKILL)
		_ = e.proc.cmd.Process.Kill()
		select {
		case <-e.proc.done:
		case <-time.After(5 * time.Second):
		}
	}
	for _, a := range e.shares {
		killCmd(a.cmd, a.procDone)
		_ = os.Remove(a.socket)
		_ = os.Remove(a.socket + ".pid")
	}
	e.shares = make(map[string]*activeShare)
	e.usbByPort = make(map[string]*activeUSB)
	e.badShareSlot = make(map[int]bool)
	if e.qmp != nil {
		_ = e.qmp.Close()
		e.qmp = nil
	}
	if e.qga != nil {
		e.qga.Close()
		e.qga = nil
	}
	e.egress.Stop()
	e.stopSSHProxy()
	e.proc = nil
	e.started = time.Time{}
	e.removeRuntimeSockets()
	return nil
}

func (e *Engine) CleanupAfterExit(p policy.Policy, gen uint64) {
	e.closeAllPortForwardListeners()
	if e.qmp != nil {
		_ = e.qmp.Close()
		e.qmp = nil
	}
	if e.qga != nil {
		e.qga.Close()
		e.qga = nil
	}
	for _, a := range e.shares {
		killCmd(a.cmd, a.procDone)
		_ = os.Remove(a.socket)
		_ = os.Remove(a.socket + ".pid")
	}
	e.shares = make(map[string]*activeShare)
	e.usbByPort = make(map[string]*activeUSB)
	e.badShareSlot = make(map[int]bool)
	e.egress.Stop()
	e.stopSSHProxy()
	e.proc = nil
	e.started = time.Time{}
	e.removeRuntimeSockets()
}

func (e *Engine) removeRuntimeSockets() {
	for _, path := range []string{
		paths.SSHSocket(e.runtimeRoot, e.name), paths.QMPSocket(e.runtimeRoot, e.name),
		paths.QGASocket(e.runtimeRoot, e.name), paths.EgressSocket(e.runtimeRoot, e.name),
		paths.DNSSocket(e.runtimeRoot, e.name),
	} {
		_ = os.Remove(path)
	}
}
