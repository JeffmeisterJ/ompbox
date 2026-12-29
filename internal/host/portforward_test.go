package host

import (
	"context"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"ompbox/internal/policy"
)

func testEngineForPortForwards() *Engine {
	e := &Engine{
		proc:              &qemuProc{done: make(chan struct{})},
		portForwards:      make(map[int]*portForwardListener),
		portForwardErrors: make(map[int]string),
	}
	e.portForwardSSHCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", "cat")
	}
	return e
}

func TestPortForwardListenerLifecycle(t *testing.T) {
	e := testEngineForPortForwards()
	// Reserve a real loopback port, then release it for the listener.
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hostPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	p := policy.Empty()
	p.PortForwards = []policy.PortForward{{HostPort: hostPort, GuestAddress: "127.0.0.1", GuestPort: 8000}}
	p, err = policy.Normalize(p)
	if err != nil {
		t.Fatal(err)
	}
	e.policy = p
	e.reconcilePortForwards()
	states := e.PortForwardStates(p)
	if len(states) != 1 || !states[0].Active {
		t.Fatalf("listener states = %+v", states)
	}
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(hostPort)), time.Second)
	if err != nil {
		t.Fatalf("dial forwarded listener: %v", err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write through forwarded listener: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("read through forwarded listener: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("forwarded echo = %q, want ping", buf)
	}
	_ = conn.Close()

	e.closeAllPortForwardListeners()
	deadline := time.Now().Add(time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(hostPort)), 20*time.Millisecond)
		if err != nil {
			break
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			t.Fatal("listener remained open after cleanup")
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.closeAllPortForwardListeners()
}

func TestPortForwardReportsBindFailure(t *testing.T) {
	e := testEngineForPortForwards()
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	hostPort := occupied.Addr().(*net.TCPAddr).Port
	p := policy.Empty()
	p.PortForwards = []policy.PortForward{{HostPort: hostPort, GuestPort: 8000}}
	p, err = policy.Normalize(p)
	if err != nil {
		t.Fatal(err)
	}
	e.policy = p
	e.reconcilePortForwards()
	states := e.PortForwardStates(p)
	if len(states) != 1 || states[0].Active || states[0].Error == "" {
		t.Fatalf("bind failure states = %+v", states)
	}
	e.closeAllPortForwardListeners()
}

func TestPortForwardRemovalClosesConnections(t *testing.T) {
	e := testEngineForPortForwards()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hostPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	p, err := policy.Normalize(policy.Policy{PortForwards: []policy.PortForward{{HostPort: hostPort, GuestPort: 8000}}})
	if err != nil {
		t.Fatal(err)
	}
	e.policy = p
	e.reconcilePortForwards()
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(hostPort)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(time.Second)
	for {
		e.forwardMu.Lock()
		count := len(e.portForwards[hostPort].conns)
		e.forwardMu.Unlock()
		if count == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("accepted connection count = %d", count)
		}
		time.Sleep(10 * time.Millisecond)
	}

	updated, err := policy.Normalize(policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	e.policy = updated
	e.reconcilePortForwards()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("removed forward connection remained open")
	}
}

func TestPortForwardSSHArgsTargetGuestEndpoint(t *testing.T) {
	e := &Engine{dataRoot: "/tmp/data", runtimeRoot: "/tmp/run", name: "demo"}
	args := e.portForwardSSHArgs("/tmp/omp box", policy.PortForward{HostPort: 18080, GuestAddress: "10.0.2.15", GuestPort: 8000})
	var target, proxy string
	for i, arg := range args {
		if arg == "-W" && i+1 < len(args) {
			target = args[i+1]
		}
		if strings.HasPrefix(arg, "ProxyCommand=") {
			proxy = arg
		}
	}
	if target != "10.0.2.15:8000" {
		t.Fatalf("SSH -W target = %q", target)
	}
	if !strings.Contains(proxy, "__bridge 'demo'") || !strings.Contains(proxy, "/tmp/omp box") {
		t.Fatalf("SSH ProxyCommand = %q", proxy)
	}
}

func TestPortForwardStatesStoppedVM(t *testing.T) {
	e := testEngineForPortForwards()
	e.proc = nil
	p, err := policy.Normalize(policy.Policy{PortForwards: []policy.PortForward{{HostPort: 18080, GuestPort: 8000}}})
	if err != nil {
		t.Fatal(err)
	}
	e.policy = p
	e.reconcilePortForwards()
	states := e.PortForwardStates(p)
	if len(states) != 1 || states[0].Active || states[0].Error != "" {
		t.Fatalf("stopped VM states = %+v", states)
	}
	e.closeAllPortForwardListeners()
}
