package guest

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "__omp-client":
			if err := RunOMPClient(); err != nil {
				var ge ExitStatusError
				if errors.As(err, &ge) {
					os.Exit(int(ge))
				}
				fmt.Fprintln(os.Stderr, "omp-sandbox:", err)
				os.Exit(1)
			}
			os.Exit(0)
		case "__omp-session-daemon":
			if err := RunOMPSessionDaemon(); err != nil {
				fmt.Fprintln(os.Stderr, "omp-sandbox:", err)
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func buildFakeOMP(t *testing.T, dir string) {
	t.Helper()
	script := `#!/bin/sh
stty raw -echo
printf '\r\nFAKE_OMP_READY pid=%s END\r\n' "$$"
while IFS= read -r line; do
  case "$line" in
    *q*) printf '\r\nFAKE_QUIT\r\n'; exit 0 ;;
    *) printf 'ECHO:%s\r\n' "$line" ;;
  esac
done
`
	if err := os.WriteFile(filepath.Join(dir, "omp"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func readPTYUntil(t *testing.T, master *os.File, needle []byte, timeout time.Duration) []byte {
	t.Helper()
	var out []byte
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		buf := make([]byte, 4096)
		n, err := master.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
			if bytes.Contains(out, needle) {
				return out
			}
		}
		if err != nil {
			break
		}
	}
	t.Fatalf("timed out waiting for %q; got %q", needle, out)
	return nil
}

func startSessionClient(t *testing.T, slave *os.File, env []string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "__omp-client")
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start client helper: %v", err)
	}
	return cmd
}

func TestOMPClientCtrlDDetachesLeavingOMPRunning(t *testing.T) {
	tmp, err := os.MkdirTemp("", "omp-session-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	binDir := filepath.Join(tmp, "bin")
	if err := os.Mkdir(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	buildFakeOMP(t, binDir)

	env := append(os.Environ(),
		"TMPDIR="+tmp,
		"PATH="+binDir+":"+os.Getenv("PATH"),
		"TERM=xterm-256color",
	)
	sockMod := filepath.Join(tmp, fmt.Sprintf("omp-sandbox-%d", os.Getuid()))

	// First attach: fake omp starts, echoes input, and Ctrl-D detaches.
	master, slave, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	cmd := startSessionClient(t, slave, env)
	_ = slave.Close()
	chars := readPTYUntil(t, master, []byte("END\r\n"), 10*time.Second)
	pidRe := regexp.MustCompile(`pid=(\d+)`)
	m := pidRe.FindSubmatch(chars)
	if len(m) != 2 {
		t.Fatalf("cannot parse fake omp pid from %q", chars)
	}
	var fakePID int
	if _, err := fmt.Sscanf(string(m[1]), "%d", &fakePID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Kill(fakePID, unix.SIGKILL) })

	if _, err := master.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	readPTYUntil(t, master, []byte("ECHO:hello"), 5*time.Second)
	if _, err := master.Write([]byte{ctrlDByte}); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("Ctrl-D detach client failed: %v", err)
	}
	_ = master.Close()
	if err := unix.Kill(fakePID, 0); err != nil {
		t.Fatalf("fake omp exited on Ctrl-D detach: %v", err)
	}
	sockPath := filepath.Join(sockMod, "session.sock")
	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("session socket after detach: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("session socket mode = %o, want 600", fi.Mode().Perm())
	}

	// Second attach reuses the same omp process.
	master2, slave2, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	cmd2 := startSessionClient(t, slave2, env)
	_ = slave2.Close()
	if _, err := master2.Write([]byte("again\n")); err != nil {
		t.Fatal(err)
	}
	readPTYUntil(t, master2, []byte("ECHO:again"), 5*time.Second)
	if _, err := master2.Write([]byte{ctrlDByte}); err != nil {
		t.Fatal(err)
	}
	if err := cmd2.Wait(); err != nil {
		t.Fatalf("second Ctrl-D detach failed: %v", err)
	}
	_ = master2.Close()
	if err := unix.Kill(fakePID, 0); err != nil {
		t.Fatalf("fake omp exited after second detach: %v", err)
	}

	// Quitting omp propagates exit and removes the session socket.
	master3, slave3, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	cmd3 := startSessionClient(t, slave3, env)
	_ = slave3.Close()
	if _, err := master3.Write([]byte("q\n")); err != nil {
		t.Fatal(err)
	}
	readPTYUntil(t, master3, []byte("FAKE_QUIT"), 5*time.Second)
	if err := cmd3.Wait(); err != nil {
		t.Fatalf("fake omp quit client failed: %v", err)
	}
	_ = master3.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); os.IsNotExist(err) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("session socket still exists after omp exit: %v", err)
	}
}
