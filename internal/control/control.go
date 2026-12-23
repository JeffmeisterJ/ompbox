package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"omp-sandbox/internal/paths"
	"omp-sandbox/internal/protocol"
	"omp-sandbox/internal/store"
)

// RequestOnce opens a fresh control connection, issues one request, and closes.
// The supervisor's lifecycle is unaffected unless the request is destructive.
func RequestOnce(ctx context.Context, dataRoot, runtimeRoot, name string, method protocol.Method, params any, timeout time.Duration) (protocol.Response, error) {
	conn, err := Connect(ctx, dataRoot, runtimeRoot, name)
	if err != nil {
		return protocol.Response{}, err
	}
	defer conn.Close()
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	return RoundTrip(conn, method, params)
}

// RoundTrip performs one JSON request/response exchange on conn.
func RoundTrip(conn net.Conn, method protocol.Method, params any) (protocol.Response, error) {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return protocol.Response{}, err
		}
		raw = b
	}
	req := protocol.Request{Method: string(method), Params: raw}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return protocol.Response{}, err
	}
	var resp protocol.Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return protocol.Response{}, err
	}
	return resp, nil
}

// Client is a persistent TUI connection to one instance supervisor.
type Client struct {
	mu          sync.Mutex
	dataRoot    string
	runtimeRoot string
	name        string
	conn        net.Conn
}

func NewClient(dataRoot, runtimeRoot, name string) (*Client, error) {
	return &Client{dataRoot: dataRoot, runtimeRoot: runtimeRoot, name: name}, nil
}

func (c *Client) ensureLocked(ctx context.Context) error {
	if c.conn != nil {
		return nil
	}
	conn, err := Connect(ctx, c.dataRoot, c.runtimeRoot, c.name)
	if err != nil {
		return err
	}
	c.conn = conn
	return nil
}

func (c *Client) Request(ctx context.Context, method protocol.Method, params any, timeout time.Duration) (protocol.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureLocked(ctx); err != nil {
		return protocol.Response{}, err
	}
	if timeout > 0 {
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return protocol.Response{}, ctx.Err()
			}
			if remaining < timeout {
				timeout = remaining
			}
		}
		_ = c.conn.SetDeadline(time.Now().Add(timeout))
	}
	resp, err := RoundTrip(c.conn, method, params)
	if err != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	return resp, err
}

func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

// Connect dials the per-instance control socket, spawning the detached
// supervisor when necessary. The per-instance flock elects exactly one spawn;
// the supervisor inherits the locked descriptor as fd 3.
func Connect(ctx context.Context, dataRoot, runtimeRoot, name string) (net.Conn, error) {
	if err := store.ValidateInstanceName(name); err != nil {
		return nil, err
	}
	if !store.InstanceExists(dataRoot, name) {
		return nil, fmt.Errorf("instance %q not found", name)
	}
	if runtimeRoot == "" {
		var err error
		runtimeRoot, err = paths.RuntimeRoot()
		if err != nil {
			return nil, err
		}
	}
	if _, err := paths.PrepareRuntimeInstance(runtimeRoot, name); err != nil {
		return nil, err
	}
	sock := paths.ControlSocket(runtimeRoot, name)
	if c, err := dialSocket(ctx, sock); err == nil {
		return c, nil
	}

	lockPath := paths.LockPath(runtimeRoot, name)
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open supervisor lock: %w", err)
	}
	err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		_ = lock.Close()
		return waitSocket(ctx, sock, 30*time.Second, nil)
	}
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("lock supervisor: %w", err)
	}

	// This process holds the lock. It is the only process allowed to remove a
	// stale socket and launch the supervisor.
	_ = os.Remove(sock)
	childDone, err := spawnSupervisor(dataRoot, runtimeRoot, name, lock, ctx)
	_ = lock.Close() // Child inherited the same locked open file description.
	if err != nil {
		return nil, err
	}
	conn, err := waitSocket(ctx, sock, 30*time.Second, childDone)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func dialSocket(ctx context.Context, sock string) (net.Conn, error) {
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, err
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc
	}
	return conn, nil
}

func waitSocket(ctx context.Context, sock string, timeout time.Duration, childDone <-chan error) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	var lastErr error
	for {
		if c, err := dialSocket(ctx, sock); err == nil {
			return c, nil
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return nil, fmt.Errorf("wait for supervisor socket: %w (%v)", ctx.Err(), lastErr)
			}
			return nil, ctx.Err()
		case err, ok := <-childDone:
			if ok && err != nil {
				return nil, fmt.Errorf("supervisor exited before control socket: %w", err)
			}
			if ok {
				return nil, fmt.Errorf("supervisor exited before control socket")
			}
			childDone = nil
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for supervisor socket: %w", lastErr)
		}
	}
}

func spawnSupervisor(dataRoot, runtimeRoot, name string, lock *os.File, ctx context.Context) (<-chan error, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	logPath := paths.LogPath(dataRoot, name)
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open supervisor log: %w", err)
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		logf.Close()
		return nil, err
	}
	cmd := exec.Command(exe, "__supervise", name)
	cmd.Stdin = devNull
	cmd.Stdout = logf
	cmd.Stderr = logf
	cmd.ExtraFiles = []*os.File{lock}
	cmd.Env = append(os.Environ(),
		"OMP_SANDBOX_DATA_ROOT="+dataRoot,
		"OMP_SANDBOX_RUNTIME_ROOT="+runtimeRoot,
		"OMP_SANDBOX_LOCK_FD=3",
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = devNull.Close()
		_ = logf.Close()
		return nil, fmt.Errorf("spawn supervisor: %w", err)
	}
	_ = devNull.Close()
	_ = logf.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return done, nil
}

// ServeConn reads requests sequentially from a control connection.
func ServeConn(conn net.Conn, handler func(protocol.Request) (protocol.Response, error)) error {
	defer conn.Close()
	r := bufio.NewReaderSize(conn, 32*1024)
	dec := json.NewDecoder(r)
	enc := json.NewEncoder(conn)
	for {
		var req protocol.Request
		if err := dec.Decode(&req); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		resp, err := handler(req)
		if err != nil {
			resp = protocol.Response{OK: false, Error: err.Error()}
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
}

// ListenControl creates the mode-0600 control Unix socket. The caller must be
// the supervisor holding the per-instance lock.
func ListenControl(path string) (net.Listener, error) {
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// VerifyLockFD verifies that the inherited descriptor is the expected lock.
func VerifyLockFD(fd int, expectedPath string) bool {
	if fd < 0 {
		return false
	}
	fdPath := fmt.Sprintf("/proc/self/fd/%d", fd)
	a, err := os.Stat(fdPath)
	if err != nil {
		return false
	}
	expectedPath, err = filepath.Abs(expectedPath)
	if err != nil {
		return false
	}
	b, err := os.Stat(expectedPath)
	if err != nil {
		return false
	}
	return os.SameFile(a, b)
}

func LockFD() (int, error) {
	s := os.Getenv("OMP_SANDBOX_LOCK_FD")
	if s == "" {
		return -1, errors.New("missing inherited supervisor lock")
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 3 {
		return -1, errors.New("invalid supervisor lock descriptor")
	}
	return n, nil
}
