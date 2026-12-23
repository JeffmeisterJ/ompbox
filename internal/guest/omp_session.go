package guest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ompSessionFrameInput  byte = 'I'
	ompSessionFrameOutput byte = 'O'
	ompSessionFrameResize byte = 'R'
	ompSessionFrameExit   byte = 'X'
	ompSessionFrameError  byte = 'E'

	ompSessionMaxFrame = 1 << 20
	ctrlDByte          = 0x04
)

// ExitStatusError carries an omp exit code back through the guest client to
// SSH's exit status.
type ExitStatusError int

func (e ExitStatusError) Error() string {
	return fmt.Sprintf("omp exited with status %d", int(e))
}

func ompSessionDir() (string, error) {
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("omp-sandbox-%d", os.Getuid()))
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("create omp session dir: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("stat omp session dir: %w", err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("omp session path %s is not a directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("omp session dir %s is owned by uid %d, expected %d", dir, st.Uid, os.Geteuid())
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return "", fmt.Errorf("secure omp session dir: %w", err)
		}
	}
	return dir, nil
}

func writeOMPFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > ompSessionMaxFrame {
		return fmt.Errorf("session frame too large: %d", len(payload))
	}
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

func readOMPFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > ompSessionMaxFrame {
		return 0, nil, fmt.Errorf("session frame too large: %d", n)
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}

func ompResizePayload(rows, cols uint16) []byte {
	var p [4]byte
	binary.BigEndian.PutUint16(p[0:2], rows)
	binary.BigEndian.PutUint16(p[2:4], cols)
	return p[:]
}

func ompTerminalSize(fd uintptr) (uint16, uint16) {
	ws, err := unix.IoctlGetWinsize(int(fd), unix.TIOCGWINSZ)
	if err != nil || ws.Row == 0 || ws.Col == 0 {
		return 24, 80
	}
	return ws.Row, ws.Col
}

func makeOMPRaw(fd int) (*unix.Termios, error) {
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	raw := *old
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP |
		unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return nil, err
	}
	return old, nil
}

// RunOMPClient attaches the SSH pty to the persistent guest omp session. Ctrl-D
// is intercepted locally (before reaching omp) and closes only this client;
// omp and its pty remain alive for the next attach.
func RunOMPClient() error {
	dir, err := ompSessionDir()
	if err != nil {
		return err
	}
	sockPath := filepath.Join(dir, "session.sock")
	conn, err := net.DialTimeout("unix", sockPath, 300*time.Millisecond)
	if err != nil {
		if err := spawnOMPSessionDaemon(dir); err != nil {
			return err
		}
		deadline := time.Now().Add(10 * time.Second)
		var dialErr error
		for {
			conn, dialErr = net.DialTimeout("unix", sockPath, 250*time.Millisecond)
			if dialErr == nil {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("connect to omp session: %w (see %s)", dialErr, filepath.Join(dir, "session.log"))
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	defer conn.Close()

	oldTermios, err := makeOMPRaw(int(os.Stdin.Fd()))
	if err != nil {
		return fmt.Errorf("attach requires an interactive terminal: %w", err)
	}
	defer func() {
		_ = unix.IoctlSetTermios(int(os.Stdin.Fd()), unix.TCSETS, oldTermios)
	}()

	var writeMu sync.Mutex
	writeFrame := func(typ byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeOMPFrame(conn, typ, payload)
	}
	sendResize := func() error {
		rows, cols := ompTerminalSize(os.Stdin.Fd())
		return writeFrame(ompSessionFrameResize, ompResizePayload(rows, cols))
	}
	if err := sendResize(); err != nil {
		return fmt.Errorf("send initial terminal size: %w", err)
	}

	detached := &atomic.Bool{}
	done := make(chan struct{})
	defer close(done)

	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	defer signal.Stop(winch)
	go func() {
		for {
			select {
			case <-winch:
				_ = sendResize()
			case <-done:
				return
			}
		}
	}()

	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, readErr := os.Stdin.Read(buf)
			if n > 0 {
				data := buf[:n]
				if idx := bytes.IndexByte(data, ctrlDByte); idx >= 0 {
					if idx > 0 {
						_ = writeFrame(ompSessionFrameInput, data[:idx])
					}
					detached.Store(true)
					_ = conn.Close()
					return
				}
				if err := writeFrame(ompSessionFrameInput, data); err != nil {
					detached.Store(true)
					_ = conn.Close()
					return
				}
			}
			if readErr != nil {
				// Closing the SSH pty or EOF acts like a detach.
				detached.Store(true)
				_ = conn.Close()
				return
			}
		}
	}()

	for {
		typ, payload, err := readOMPFrame(conn)
		if err != nil {
			if detached.Load() {
				return nil
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				if detached.Load() {
					return nil
				}
				return errors.New("omp session closed without an exit status")
			}
			return fmt.Errorf("read omp session: %w", err)
		}
		switch typ {
		case ompSessionFrameOutput:
			if len(payload) > 0 {
				if _, err := os.Stdout.Write(payload); err != nil {
					return fmt.Errorf("write terminal output: %w", err)
				}
			}
		case ompSessionFrameExit:
			if len(payload) != 4 {
				return fmt.Errorf("invalid exit frame length %d", len(payload))
			}
			code := int(int32(binary.BigEndian.Uint32(payload)))
			if code == 0 {
				return nil
			}
			return ExitStatusError(code)
		case ompSessionFrameError:
			return errors.New(string(payload))
		}
	}
}

func spawnOMPSessionDaemon(dir string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate omp-sandbox: %w", err)
	}
	logPath := filepath.Join(dir, "session.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open session log: %w", err)
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		_ = logf.Close()
		return err
	}
	cmd := exec.Command(exe, "__omp-session-daemon")
	cmd.Stdin = devNull
	cmd.Stdout = logf
	cmd.Stderr = logf
	cmd.Env = os.Environ()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	startErr := cmd.Start()
	_ = devNull.Close()
	_ = logf.Close()
	if startErr != nil {
		return fmt.Errorf("start omp session daemon: %w", startErr)
	}
	_ = cmd.Process.Release()
	return nil
}

func openPTY() (*os.File, *os.File, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("unlock pty: %w", err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("get pty number: %w", err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("open pty slave: %w", err)
	}
	return master, slave, nil
}

type ompSessionServer struct {
	master *os.File
	pid    int

	mu           sync.Mutex
	writeMu      sync.Mutex
	active       net.Conn
	everAttached bool
	initialOut   bytes.Buffer
	rows         uint16
	cols         uint16
	haveSize     bool
}

func (s *ompSessionServer) sendOutput(data []byte) {
	s.sendFrame(ompSessionFrameOutput, data)
}

func (s *ompSessionServer) sendFrame(typ byte, payload []byte) bool {
	s.mu.Lock()
	conn := s.active
	if conn == nil {
		if typ == ompSessionFrameOutput && !s.everAttached && len(payload) > 0 {
			space := ompSessionMaxFrame - s.initialOut.Len()
			if space > 0 {
				if len(payload) > space {
					payload = payload[:space]
				}
				_, _ = s.initialOut.Write(payload)
			}
		}
		s.mu.Unlock()
		return true
	}
	s.mu.Unlock()
	s.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	err := writeOMPFrame(conn, typ, payload)
	if err == nil {
		_ = conn.SetWriteDeadline(time.Time{})
	}
	s.writeMu.Unlock()
	if err != nil {
		_ = conn.Close()
		return false
	}
	return true
}

func (s *ompSessionServer) closeActive() {
	s.mu.Lock()
	conn := s.active
	s.active = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (s *ompSessionServer) resize(rows, cols uint16, forceRepaint bool) {
	if rows == 0 || cols == 0 {
		return
	}
	setSize := func(r, c uint16) error {
		return unix.IoctlSetWinsize(int(s.master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: r, Col: c})
	}
	winch := func() {
		if err := unix.Kill(-s.pid, unix.SIGWINCH); err != nil {
			_ = unix.Kill(s.pid, unix.SIGWINCH)
		}
	}
	// A TUI keeps its own framebuffer and may skip a full repaint when SIGWINCH
	// reports the same dimensions. On reattach, briefly bounce the pty size so
	// omp/bubbletea receives a real size change and redraws the whole screen for
	// the new SSH terminal.
	if forceRepaint && s.haveSize && s.rows == rows && s.cols == cols {
		tempRows := rows
		if tempRows > 1 {
			tempRows--
		} else {
			tempRows++
		}
		if setSize(tempRows, cols) == nil {
			winch()
			time.Sleep(20 * time.Millisecond)
		}
	}
	if err := setSize(rows, cols); err != nil {
		return
	}
	s.rows, s.cols, s.haveSize = rows, cols, true
	winch()
}

func (s *ompSessionServer) handleClient(conn net.Conn) {
	defer conn.Close()
	s.mu.Lock()
	if s.active != nil {
		s.mu.Unlock()
		_ = writeOMPFrame(conn, ompSessionFrameError,
			[]byte("omp is already attached; press Ctrl-D in the active terminal to detach"))
		return
	}
	reattach := s.everAttached
	s.writeMu.Lock()
	s.active = conn
	s.everAttached = true
	pending := append([]byte(nil), s.initialOut.Bytes()...)
	s.initialOut.Reset()
	s.mu.Unlock()
	if len(pending) > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		err := writeOMPFrame(conn, ompSessionFrameOutput, pending)
		if err == nil {
			_ = conn.SetWriteDeadline(time.Time{})
		}
		if err != nil {
			s.writeMu.Unlock()
			s.mu.Lock()
			if s.active == conn {
				s.active = nil
			}
			s.mu.Unlock()
			return
		}
	}
	s.writeMu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.active == conn {
			s.active = nil
		}
		s.mu.Unlock()
	}()

	for {
		typ, payload, err := readOMPFrame(conn)
		if err != nil {
			return
		}
		switch typ {
		case ompSessionFrameInput:
			if len(payload) > 0 {
				if _, err := s.master.Write(payload); err != nil {
					return
				}
			}
		case ompSessionFrameResize:
			if len(payload) == 4 {
				rows := binary.BigEndian.Uint16(payload[0:2])
				cols := binary.BigEndian.Uint16(payload[2:4])
				s.resize(rows, cols, reattach)
			}
		}
	}
}

func (s *ompSessionServer) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleClient(conn)
	}
}

// RunOMPSessionDaemon owns the persistent guest pty and omp process. It exits
// and removes its socket only when omp itself exits.
func RunOMPSessionDaemon() error {
	dir, err := ompSessionDir()
	if err != nil {
		return err
	}
	lockf, err := os.OpenFile(filepath.Join(dir, "session.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open session lock: %w", err)
	}
	defer lockf.Close()
	if err := unix.Flock(int(lockf.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil
		}
		return fmt.Errorf("lock omp session: %w", err)
	}
	defer func() { _ = unix.Flock(int(lockf.Fd()), unix.LOCK_UN) }()

	sockPath := filepath.Join(dir, "session.sock")
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen omp session: %w", err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()
	if err := os.Chmod(sockPath, 0o600); err != nil {
		return fmt.Errorf("chmod omp session socket: %w", err)
	}

	master, slave, err := openPTY()
	if err != nil {
		return err
	}
	defer master.Close()
	_ = unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80})

	ompPath, err := exec.LookPath("omp")
	if err != nil {
		return fmt.Errorf("locate omp: %w", err)
	}
	cmd := exec.Command(ompPath)
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.Env = os.Environ()
	if cwd, err := os.Getwd(); err == nil {
		cmd.Dir = cwd
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		return fmt.Errorf("start omp: %w", err)
	}
	_ = slave.Close()

	srv := &ompSessionServer{master: master, pid: cmd.Process.Pid}
	go srv.acceptLoop(ln)

	ptyDone := make(chan struct{})
	go func() {
		defer close(ptyDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				srv.sendOutput(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	select {
	case <-ptyDone:
	case <-time.After(2 * time.Second):
		_ = master.Close()
	}
	code := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	var exitPayload [4]byte
	binary.BigEndian.PutUint32(exitPayload[:], uint32(int32(code)))
	srv.sendFrame(ompSessionFrameExit, exitPayload[:])
	srv.closeActive()
	return nil
}
