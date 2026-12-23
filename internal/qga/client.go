package qga

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

type qgaError struct {
	Class string `json:"class"`
	Desc  string `json:"desc"`
}

func (e *qgaError) Error() string { return e.Class + ": " + e.Desc }

// Client is a lazy, reconnecting QEMU guest agent client.
type Client struct {
	socket string
	mu     sync.Mutex
	conn   net.Conn
	br     *bufio.Reader
	seq    int64
}

func New(socket string) *Client { return &Client{socket: socket} }

func (c *Client) connectLocked(ctx context.Context) error {
	if c.conn != nil {
		return nil
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "unix", c.socket)
	if err != nil {
		return err
	}
	c.conn = conn
	c.br = bufio.NewReaderSize(conn, 256*1024)
	return nil
}

func (c *Client) dropLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.conn = nil
	c.br = nil
}

func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropLocked()
}

func (c *Client) Call(ctx context.Context, command string, arguments any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.connectLocked(ctx); err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(deadline)
	} else {
		_ = c.conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	defer c.conn.SetDeadline(time.Time{})
	c.seq++
	id := fmt.Sprintf("omp-%d", c.seq)
	req := map[string]any{"execute": command, "id": id}
	if arguments != nil {
		req["arguments"] = arguments
	}
	if err := json.NewEncoder(c.conn).Encode(req); err != nil {
		c.dropLocked()
		return nil, err
	}
	for {
		line, err := c.br.ReadBytes('\n')
		if err != nil {
			c.dropLocked()
			return nil, err
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" || trimmed == "\x00" {
			continue
		}
		var raw struct {
			ID     any             `json:"id,omitempty"`
			Return json.RawMessage `json:"return,omitempty"`
			Error  *qgaError       `json:"error,omitempty"`
		}
		if jerr := json.Unmarshal([]byte(trimmed), &raw); jerr != nil {
			// QGA can emit stray whitespace/control bytes; skip non-JSON lines.
			continue
		}
		if raw.ID != nil && fmt.Sprint(raw.ID) != id {
			continue
		}
		if raw.ID == nil && len(raw.Return) == 0 && raw.Error == nil {
			continue
		}
		if raw.Error != nil {
			return nil, fmt.Errorf("QGA %s: %w", command, raw.Error)
		}
		return raw.Return, nil
	}
}

type execResult struct {
	PID      int    `json:"pid"`
	Exited   bool   `json:"exited"`
	ExitCode int    `json:"exitcode"`
	Signal   int    `json:"signal"`
	OutData  string `json:"out-data"`
	ErrData  string `json:"err-data"`
}

// Exec runs a command and waits for its exit status. Standard output and error
// are returned decoded.
func (c *Client) Exec(ctx context.Context, path string, argv []string, timeout time.Duration) (int, []byte, []byte, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if argv == nil {
		argv = []string{}
	}
	args := map[string]any{
		"path":           path,
		"arg":            argv,
		"capture-output": true,
	}
	raw, err := c.Call(ctx, "guest-exec", args)
	if err != nil {
		return -1, nil, nil, err
	}
	var er execResult
	if err := json.Unmarshal(raw, &er); err != nil {
		return -1, nil, nil, fmt.Errorf("decode guest-exec: %w", err)
	}
	pid := er.PID
	for {
		raw, err = c.Call(ctx, "guest-exec-status", map[string]any{"pid": pid})
		if err != nil {
			return -1, nil, nil, err
		}
		er = execResult{}
		if err := json.Unmarshal(raw, &er); err != nil {
			return -1, nil, nil, fmt.Errorf("decode guest-exec-status: %w", err)
		}
		if er.Exited {
			out, err1 := base64.StdEncoding.DecodeString(er.OutData)
			errOut, err2 := base64.StdEncoding.DecodeString(er.ErrData)
			if err1 != nil {
				err1 = fmt.Errorf("decode guest stdout: %w", err1)
			}
			if err2 != nil && err1 == nil {
				err1 = fmt.Errorf("decode guest stderr: %w", err2)
			}
			if err1 != nil {
				return er.ExitCode, out, errOut, err1
			}
			if er.Signal != 0 {
				return er.ExitCode, out, errOut, fmt.Errorf("guest process killed by signal %d", er.Signal)
			}
			return er.ExitCode, out, errOut, nil
		}
		select {
		case <-ctx.Done():
			return -1, nil, nil, fmt.Errorf("guest command timed out: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Ping verifies the guest agent is responsive.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.Call(ctx, "guest-ping", nil)
	if err != nil {
		return err
	}
	return nil
}

// WaitReady waits for the QGA socket and a successful guest-ping.
func (c *Client) WaitReady(ctx context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var lastErr error
	for {
		callCtx, cc := context.WithTimeout(ctx, 2*time.Second)
		err := c.Ping(callCtx)
		cc()
		if err == nil {
			return nil
		}
		lastErr = err
		if errors.Is(err, io.EOF) {
			c.Close()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("guest agent not ready: %w (%v)", ctx.Err(), lastErr)
		case <-time.After(250 * time.Millisecond):
		}
	}
}
