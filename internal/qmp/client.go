package qmp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

type qmpError struct {
	Class string `json:"class"`
	Desc  string `json:"desc"`
}

func (e *qmpError) Error() string { return e.Class + ": " + e.Desc }

type Event struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

type wireMessage struct {
	QMP    json.RawMessage `json:"QMP,omitempty"`
	ID     any             `json:"id,omitempty"`
	Return json.RawMessage `json:"return,omitempty"`
	Error  *qmpError       `json:"error,omitempty"`
	Event  string          `json:"event,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
}

type response struct {
	ret json.RawMessage
	err error
}

// Client is a QMP connection with asynchronous event demultiplexing.
type Client struct {
	conn net.Conn

	cmdMu sync.Mutex
	seq   int64
	wmu   sync.Mutex

	mu      sync.Mutex
	pending map[string]chan response
	events  []Event
	notify  chan struct{}
	closed  bool
	readErr error
	connCh  chan struct{}
}

func Connect(ctx context.Context, path string) (*Client, error) {
	var conn net.Conn
	var err error
	deadline, hasDeadline := ctx.Deadline()
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err = d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if hasDeadline {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	c := &Client{
		conn:    conn,
		pending: make(map[string]chan response),
		notify:  make(chan struct{}, 1),
		connCh:  make(chan struct{}),
	}
	br := bufio.NewReaderSize(conn, 256*1024)
	// Greeting.
	line, err := br.ReadBytes('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read QMP greeting: %w", err)
	}
	var greet wireMessage
	if err := json.Unmarshal(line, &greet); err != nil || len(greet.QMP) == 0 {
		conn.Close()
		return nil, fmt.Errorf("invalid QMP greeting: %s", string(line))
	}
	_ = conn.SetDeadline(time.Time{})
	go c.readLoop(br)
	if _, err := c.Execute(ctx, "qmp_capabilities", nil); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) readLoop(br *bufio.Reader) {
	defer close(c.connCh)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			var msg wireMessage
			if jerr := json.Unmarshal(line, &msg); jerr == nil {
				if msg.Event != "" {
					c.addEvent(Event{Event: msg.Event, Data: msg.Data})
					continue
				}
				if msg.ID != nil {
					id := fmt.Sprint(msg.ID)
					resp := response{ret: msg.Return}
					if msg.Error != nil {
						resp.err = msg.Error
					}
					c.mu.Lock()
					ch := c.pending[id]
					delete(c.pending, id)
					c.mu.Unlock()
					if ch != nil {
						ch <- resp
					}
				}
			}
		}
		if err != nil {
			c.mu.Lock()
			c.closed = true
			c.readErr = err
			for id, ch := range c.pending {
				delete(c.pending, id)
				ch <- response{err: fmt.Errorf("QMP connection closed: %w", err)}
			}
			c.notifyLocked()
			c.mu.Unlock()
			return
		}
	}
}

func (c *Client) notifyLocked() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *Client) addEvent(ev Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	if len(c.events) > 512 {
		c.events = append([]Event(nil), c.events[len(c.events)-256:]...)
	}
	c.notifyLocked()
	c.mu.Unlock()
}

func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *Client) Closed() <-chan struct{} {
	return c.connCh
}

func (c *Client) Execute(ctx context.Context, command string, arguments any) (json.RawMessage, error) {
	c.cmdMu.Lock()
	defer c.cmdMu.Unlock()
	c.mu.Lock()
	if c.closed {
		err := c.readErr
		c.mu.Unlock()
		if err == nil {
			err = errors.New("QMP connection closed")
		}
		return nil, err
	}
	c.seq++
	id := fmt.Sprintf("cmd-%d", c.seq)
	ch := make(chan response, 1)
	c.pending[id] = ch
	c.mu.Unlock()

	payload := map[string]any{"execute": command, "id": id}
	if arguments != nil {
		payload["arguments"] = arguments
	}
	c.wmu.Lock()
	err := json.NewEncoder(c.conn).Encode(payload)
	c.wmu.Unlock()
	if err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, err
	}
	select {
	case resp := <-ch:
		if resp.err != nil {
			return nil, fmt.Errorf("QMP %s: %w", command, resp.err)
		}
		return resp.ret, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, ctx.Err()
	case <-c.connCh:
		c.mu.Lock()
		err := c.readErr
		c.mu.Unlock()
		if err == nil {
			err = errors.New("QMP connection closed")
		}
		return nil, fmt.Errorf("QMP %s: %w", command, err)
	}
}

// EventMark returns the current event log position.
func (c *Client) EventMark() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

// WaitEvent waits for an event at or after mark matching pred.
func (c *Client) WaitEvent(ctx context.Context, mark int, name string, pred func(Event) bool, timeout time.Duration) error {
	if mark < 0 {
		mark = 0
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		c.mu.Lock()
		for i := mark; i < len(c.events); i++ {
			ev := c.events[i]
			if ev.Event == name && (pred == nil || pred(ev)) {
				c.mu.Unlock()
				return nil
			}
		}
		if c.closed {
			err := c.readErr
			c.mu.Unlock()
			if err == nil {
				err = errors.New("QMP closed")
			}
			return err
		}
		notify := c.notify
		c.mu.Unlock()
		select {
		case <-notify:
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for QMP event %s", name)
		}
	}
}

func (c *Client) DeviceDeleted(ctx context.Context, mark int, id string, timeout time.Duration) error {
	return c.WaitEvent(ctx, mark, "DEVICE_DELETED", func(ev Event) bool {
		var d struct {
			Device string `json:"device"`
		}
		if json.Unmarshal(ev.Data, &d) != nil {
			return false
		}
		return d.Device == id
	}, timeout)
}
