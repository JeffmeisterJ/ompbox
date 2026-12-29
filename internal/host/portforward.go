package host

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"ompbox/internal/paths"
	"ompbox/internal/policy"
)

// PortForwardState reports the actual listener state for one desired forward.
type PortForwardState struct {
	ID       string
	HostPort int
	Active   bool
	Error    string
}

type portForwardListener struct {
	forward policy.PortForward
	ln      net.Listener
	conns   map[net.Conn]context.CancelFunc
}

// reconcilePortForwards reconciles host listeners with the current policy.
// Each accepted connection gets its own ssh -W process; the listener itself is
// the only process that binds the configured host port.
func (e *Engine) reconcilePortForwards() {
	e.policyMu.RLock()
	desiredPolicy := e.policy.Clone()
	e.policyMu.RUnlock()

	e.forwardMu.Lock()
	defer e.forwardMu.Unlock()
	if !e.Running() {
		for hostPort, active := range e.portForwards {
			e.closePortForwardListenerLocked(active)
			delete(e.portForwards, hostPort)
		}
		e.portForwardErrors = make(map[int]string)
		return
	}

	if e.portForwards == nil {
		e.portForwards = make(map[int]*portForwardListener)
	}
	if e.portForwardErrors == nil {
		e.portForwardErrors = make(map[int]string)
	}
	desired := make(map[int]policy.PortForward, len(desiredPolicy.PortForwards))
	for _, f := range desiredPolicy.PortForwards {
		desired[f.HostPort] = f
	}
	for hostPort, active := range e.portForwards {
		f, ok := desired[hostPort]
		if !ok || active.forward.GuestAddress != f.GuestAddress || active.forward.GuestPort != f.GuestPort {
			e.closePortForwardListenerLocked(active)
			delete(e.portForwards, hostPort)
		}
	}
	for hostPort, f := range desired {
		if _, ok := e.portForwards[hostPort]; ok {
			continue
		}
		ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(hostPort)))
		if err != nil {
			e.portForwardErrors[hostPort] = err.Error()
			continue
		}
		active := &portForwardListener{forward: f, ln: ln, conns: make(map[net.Conn]context.CancelFunc)}
		e.portForwards[hostPort] = active
		delete(e.portForwardErrors, hostPort)
		go e.acceptPortForward(active)
	}
}

func (e *Engine) acceptPortForward(active *portForwardListener) {
	for {
		conn, err := active.ln.Accept()
		if err != nil {
			return
		}
		e.forwardMu.Lock()
		if e.portForwards[active.forward.HostPort] != active {
			e.forwardMu.Unlock()
			_ = conn.Close()
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		active.conns[conn] = cancel
		e.forwardMu.Unlock()
		go e.servePortForward(active, conn, ctx, cancel)
	}
}

func (e *Engine) servePortForward(active *portForwardListener, conn net.Conn, ctx context.Context, cancel context.CancelFunc) {
	defer func() {
		e.forwardMu.Lock()
		delete(active.conns, conn)
		e.forwardMu.Unlock()
		cancel()
		_ = conn.Close()
	}()

	exe, err := os.Executable()
	if err != nil {
		return
	}
	sshCommand := e.portForwardSSHCommand
	if sshCommand == nil {
		sshCommand = exec.CommandContext
	}
	cmd := sshCommand(ctx, "ssh", e.portForwardSSHArgs(exe, active.forward)...)
	cmd.Env = append(os.Environ(),
		"OMPBOX_DATA_ROOT="+e.dataRoot,
		"OMPBOX_RUNTIME_ROOT="+e.runtimeRoot,
	)
	cmd.Stdin = conn
	cmd.Stdout = conn
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	_ = cmd.Run()
}

func (e *Engine) portForwardSSHArgs(exe string, forward policy.PortForward) []string {
	guestTarget := net.JoinHostPort(forward.GuestAddress, strconv.Itoa(forward.GuestPort))
	return []string{
		"-T", "-N",
		"-W", guestTarget,
		"-i", paths.KeyPath(e.dataRoot, e.name),
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + paths.KnownHostsPath(e.dataRoot, e.name),
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=10",
		"-o", "ProxyCommand=" + qemuShellQuote(exe) + " __bridge " + qemuShellQuote(e.name),
		"-o", "HostName=ompbox-" + e.name,
		"-o", "User=omp",
		"ompbox-" + e.name,
	}
}

func (e *Engine) closePortForwardListenerLocked(active *portForwardListener) {
	if active.ln != nil {
		_ = active.ln.Close()
	}
	for conn, cancel := range active.conns {
		cancel()
		_ = conn.Close()
	}
	active.conns = make(map[net.Conn]context.CancelFunc)
}

func (e *Engine) closeAllPortForwardListeners() {
	e.forwardMu.Lock()
	defer e.forwardMu.Unlock()
	for hostPort, active := range e.portForwards {
		e.closePortForwardListenerLocked(active)
		delete(e.portForwards, hostPort)
	}
	e.portForwardErrors = make(map[int]string)
}

// PortForwardStates returns actual listener states for the desired policy.
func (e *Engine) PortForwardStates(p policy.Policy) []PortForwardState {
	e.forwardMu.Lock()
	defer e.forwardMu.Unlock()
	out := make([]PortForwardState, 0, len(p.PortForwards))
	for _, f := range p.PortForwards {
		state := PortForwardState{ID: f.ID, HostPort: f.HostPort}
		if active, ok := e.portForwards[f.HostPort]; ok && active.forward.GuestAddress == f.GuestAddress && active.forward.GuestPort == f.GuestPort {
			state.Active = true
		} else if errText := e.portForwardErrors[f.HostPort]; errText != "" {
			state.Error = errText
		}
		out = append(out, state)
	}
	return out
}
