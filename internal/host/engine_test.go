package host

import (
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQEMUUserNetArgUsesLoopbackSSHForward(t *testing.T) {
	e := &Engine{runtimeRoot: "/tmp/ompbox-run", name: "demo"}
	arg := qemuUserNetArg(e, 23456)
	if !strings.Contains(arg, "hostfwd=tcp:127.0.0.1:23456-:22") {
		t.Fatalf("netdev arg = %q, want loopback TCP SSH hostfwd", arg)
	}
	if strings.Contains(arg, "hostfwd=unix") {
		t.Fatalf("netdev arg still uses unsupported Unix hostfwd: %q", arg)
	}
}

func TestUnixTCPProxyBridgesConnections(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	sock := filepath.Join(t.TempDir(), "ssh.sock")
	unixLn, err := startUnixTCPProxy(sock, tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer unixLn.Close()
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo through proxy = %q, want ping", buf)
	}
}
