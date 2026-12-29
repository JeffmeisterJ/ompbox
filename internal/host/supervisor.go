package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ompbox/internal/control"
	"ompbox/internal/paths"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
	"ompbox/internal/store"
	"ompbox/internal/usb"
)

const (
	maxEvents          = 200
	guestOMPConfigPath = "/home/omp/.omp/agent/config.yml"
	guestOMPModelsPath = "/home/omp/.omp/agent/models.yml"
)

type Supervisor struct {
	dataRoot    string
	runtimeRoot string
	name        string
	cwd         string
	spec        protocol.InstanceSpec
	engine      VMBackend

	mu             sync.Mutex
	pol            policy.Policy
	state          string
	reconciled     bool
	startedAt      time.Time
	lastErr        string
	lastMutationAt *time.Time
	events         []protocol.Event
	fsErrors       map[string]string
	usbErrors      map[string]string

	ctx        context.Context
	listener   net.Listener
	conns      map[net.Conn]struct{}
	exiting    bool
	destroying bool
	destroyed  bool
	exitCh     chan struct{}
	exitOnce   sync.Once
	stopTickCh chan struct{}
}

type NewSupervisorParams struct {
	DataRoot    string
	RuntimeRoot string
	Name        string
	CWD         string    // optional; defaults to the process working directory
	Engine      VMBackend // optional for tests
}

func NewSupervisor(p NewSupervisorParams) (*Supervisor, error) {
	if err := store.ValidateInstanceName(p.Name); err != nil {
		return nil, err
	}
	spec, err := store.LoadInstance(p.DataRoot, p.Name)
	if err != nil {
		return nil, err
	}
	pol, err := store.LoadPolicy(p.DataRoot, p.Name)
	if err != nil {
		return nil, fmt.Errorf("load policy: %w", err)
	}
	eng := p.Engine
	if eng == nil {
		eng = NewEngine(p.DataRoot, p.RuntimeRoot, p.Name)
	}
	cwd := p.CWD
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("resolve working directory: %w", err)
		}
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return nil, fmt.Errorf("resolve working directory %q: %w", cwd, err)
	}
	s := &Supervisor{
		dataRoot:    p.DataRoot,
		runtimeRoot: p.RuntimeRoot,
		name:        p.Name,
		cwd:         filepath.Clean(absCwd),
		spec:        spec,
		engine:      eng,
		pol:         pol,
		state:       protocol.StateStopped,
		events:      []protocol.Event{},
		fsErrors:    map[string]string{},
		usbErrors:   map[string]string{},
		conns:       make(map[net.Conn]struct{}),
		exitCh:      make(chan struct{}),
		stopTickCh:  make(chan struct{}),
	}
	s.addEventLocked("info", "supervisor initialized")
	return s, nil
}

func (s *Supervisor) triggerExit() {
	s.exitOnce.Do(func() { close(s.exitCh) })
}

func (s *Supervisor) addEventLocked(level, msg string) {
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	s.events = append(s.events, protocol.Event{Time: time.Now().UTC(), Level: level, Message: msg})
	if len(s.events) > maxEvents {
		s.events = append([]protocol.Event(nil), s.events[len(s.events)-maxEvents:]...)
	}
}

func (s *Supervisor) recordErrorLocked(key, errMsg string) {
	old := s.fsErrors[key]
	if errMsg == "" {
		if old != "" {
			delete(s.fsErrors, key)
			s.addEventLocked("info", key+" recovered")
		}
		return
	}
	s.fsErrors[key] = errMsg
	if old != errMsg {
		s.addEventLocked("error", key+": "+errMsg)
	}
}

func (s *Supervisor) recordUSBErrorLocked(key, errMsg string) {
	old := s.usbErrors[key]
	if errMsg == "" {
		if old != "" {
			delete(s.usbErrors, key)
			s.addEventLocked("info", "usb "+key+" recovered")
		}
		return
	}
	s.usbErrors[key] = errMsg
	if old != errMsg {
		s.addEventLocked("error", "usb "+key+": "+errMsg)
	}
}

// Run serves the per-instance control socket. The caller holds the inherited
// supervisor flock; only one supervisor can reach this loop for an instance.
func (s *Supervisor) Run(ctx context.Context) error {
	s.ctx = ctx
	lockPath := paths.LockPath(s.runtimeRoot, s.name)
	fd, err := control.LockFD()
	if err != nil {
		return err
	}
	if !control.VerifyLockFD(fd, lockPath) {
		return fmt.Errorf("supervisor lock descriptor does not reference %s", lockPath)
	}
	if _, err := paths.PrepareRuntimeInstance(s.runtimeRoot, s.name); err != nil {
		return err
	}
	ctrlPath := paths.ControlSocket(s.runtimeRoot, s.name)
	ln, err := control.ListenControl(ctrlPath)
	if err != nil {
		return err
	}
	s.listener = ln
	defer func() {
		_ = ln.Close()
		_ = os.Remove(ctrlPath)
		close(s.stopTickCh)
		s.mu.Lock()
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	acceptCh := make(chan net.Conn)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case acceptCh <- c:
			case <-ctx.Done():
				_ = c.Close()
				return
			case <-s.exitCh:
				_ = c.Close()
				return
			}
		}
	}()
	go s.ticker()

	acceptChOpen := true
	for {
		select {
		case c, ok := <-acceptCh:
			if !ok || c == nil {
				acceptCh = nil
				continue
			}
			s.mu.Lock()
			if s.exiting || s.destroying {
				s.mu.Unlock()
				_ = c.Close()
				continue
			}
			s.conns[c] = struct{}{}
			s.mu.Unlock()
			go s.handleConn(c)
		case <-ctx.Done():
			s.shutdown(ctx)
			return nil
		case <-s.exitCh:
			return nil
		}
		_ = acceptChOpen
	}
}

func (s *Supervisor) ticker() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.stopTickCh:
			return
		case <-s.exitCh:
			return
		case <-t.C:
			s.tick()
		}
	}
}

func (s *Supervisor) tick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == protocol.StateRunning {
		if !s.engine.Running() {
			s.handleUnexpectedExitLocked()
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		s.reconcileUSBOnlyLocked(ctx)
		cancel()
	}
}

func (s *Supervisor) handleUnexpectedExitLocked() {
	if s.state != protocol.StateRunning {
		return
	}
	s.engine.CleanupAfterExit(s.pol, s.pol.Generation)
	s.state = protocol.StateFailed
	s.reconciled = false
	s.startedAt = time.Time{}
	s.lastErr = "QEMU exited unexpectedly"
	s.fsErrors = map[string]string{}
	s.usbErrors = map[string]string{}
	s.addEventLocked("error", s.lastErr)
}

func (s *Supervisor) acceptContextLocked() (context.Context, context.CancelFunc) {
	base := s.ctx
	if base == nil {
		base = context.Background()
	}
	return context.WithTimeout(base, 10*time.Minute)
}

func (s *Supervisor) shutdown(parent context.Context) {
	s.mu.Lock()
	if s.exiting {
		s.mu.Unlock()
		return
	}
	s.exiting = true
	if s.listener != nil {
		_ = s.listener.Close()
	}
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	engine := s.engine
	pol := s.pol.Clone()
	state := s.state
	gameCtx := context.Background()
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	if state == protocol.StateRunning || engine.Running() {
		stopCtx, cancel := context.WithTimeout(gameCtx, 30*time.Second)
		_ = engine.Stop(stopCtx, pol, pol.Generation)
		cancel()
		s.mu.Lock()
		s.state = protocol.StateStopped
		s.startedAt = time.Time{}
		s.mu.Unlock()
	}
	s.triggerExit()
}

func (s *Supervisor) handleConn(conn net.Conn) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		s.connClosed(conn)
	}()
	br := bufio.NewReaderSize(conn, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 1024*1024 {
			return
		}
		if err != nil {
			return
		}
		var req protocol.Request
		if err := json.Unmarshal(line, &req); err != nil {
			resp := protocol.Response{OK: false, Error: "invalid request JSON: " + err.Error()}
			_ = json.NewEncoder(conn).Encode(resp)
			return
		}
		resp, destroy := s.dispatch(req)
		if err := json.NewEncoder(conn).Encode(resp); err != nil {
			return
		}
		if destroy {
			s.performDestroy(conn)
			return
		}
	}
}

func (s *Supervisor) connClosed(conn net.Conn) {
	s.mu.Lock()
	if s.exiting || s.destroying {
		s.mu.Unlock()
		return
	}
	should := s.state == protocol.StateStopped && len(s.conns) == 0
	s.mu.Unlock()
	if !should {
		return
	}
	go func() {
		time.Sleep(120 * time.Millisecond)
		s.mu.Lock()
		if s.exiting || s.destroying || s.state != protocol.StateStopped || len(s.conns) != 0 {
			s.mu.Unlock()
			return
		}
		s.exiting = true
		if s.listener != nil {
			_ = s.listener.Close()
		}
		s.mu.Unlock()
		s.triggerExit()
	}()
}

func (s *Supervisor) performDestroy(current net.Conn) {
	s.mu.Lock()
	if s.destroying {
		s.mu.Unlock()
		return
	}
	s.destroying = true
	s.exiting = true
	if s.listener != nil {
		_ = s.listener.Close()
	}
	other := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		if c != current {
			other = append(other, c)
		}
	}
	s.mu.Unlock()
	for _, c := range other {
		_ = c.Close()
	}
	if err := store.DestroyInstance(s.dataRoot, s.name); err != nil {
		s.mu.Lock()
		s.lastErr = "destroy instance: " + err.Error()
		s.addEventLocked("error", s.lastErr)
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		s.destroyed = true
		s.addEventLocked("info", "instance destroyed")
		s.mu.Unlock()
	}
	_ = os.Remove(paths.ControlSocket(s.runtimeRoot, s.name))
	s.triggerExit()
}

func (s *Supervisor) dispatch(req protocol.Request) (protocol.Response, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.destroying {
		return protocol.Response{OK: false, Error: "instance is being destroyed"}, false
	}
	if s.exiting {
		return protocol.Response{OK: false, Error: "supervisor is shutting down"}, false
	}
	resp, destroy, err := s.handleLocked(protocol.Method(req.Method), req.Params)
	if err != nil {
		return protocol.Response{OK: false, Error: err.Error(), Snapshot: s.snapshotLocked()}, destroy
	}
	if resp.Snapshot == nil {
		resp.Snapshot = s.snapshotLocked()
	}
	resp.OK = true
	return resp, destroy
}

func decodeParams(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("invalid parameters: %w", err)
	}
	return nil
}

func (s *Supervisor) currentCtxLocked(timeout time.Duration) (context.Context, context.CancelFunc) {
	base := s.ctx
	if base == nil {
		base = context.Background()
	}
	return context.WithTimeout(base, timeout)
}

func (s *Supervisor) touchedLocked() {
	now := time.Now().UTC()
	s.lastMutationAt = &now
}

func (s *Supervisor) handleLocked(method protocol.Method, raw json.RawMessage) (protocol.Response, bool, error) {
	switch method {
	case protocol.MethodSnapshot, "":
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodReadOMPConfig:
		if s.state != protocol.StateRunning || !s.engine.Running() {
			return protocol.Response{}, false, errors.New("VM must be running to read the sandbox OMP config")
		}
		ctx, cancel := s.currentCtxLocked(25 * time.Second)
		defer cancel()
		data, err := s.engine.ReadGuestFile(ctx, guestOMPConfigPath)
		if err != nil {
			return protocol.Response{}, false, err
		}
		models, _, err := s.engine.ReadGuestFileOptional(ctx, guestOMPModelsPath)
		if err != nil {
			return protocol.Response{}, false, err
		}
		return protocol.Response{OK: true, OMPConfig: string(data), OMPModels: string(models)}, false, nil
	case protocol.MethodStart:
		return s.startLocked()
	case protocol.MethodStop:
		return s.stopLocked()
	case protocol.MethodAddShare:
		var p protocol.AddShareParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, err := policy.AddShare(&s.pol, policy.Share{Name: p.Name, Source: p.Source, Mode: p.Mode})
		if err != nil {
			return protocol.Response{}, false, err
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", fmt.Sprintf("desired share %s added (%s %s)", p.Name, p.Mode, p.Source))
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodRemoveShare:
		var p protocol.RemoveShareParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, err := policy.RemoveShare(&s.pol, p.Name)
		if err != nil {
			return protocol.Response{}, false, err
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", "desired share "+p.Name+" removed")
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodSetShareMode:
		var p protocol.SetShareModeParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, err := policy.SetShareMode(&s.pol, p.Name, p.Mode)
		if err != nil {
			return protocol.Response{}, false, err
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", fmt.Sprintf("desired share %s mode set to %s", p.Name, p.Mode))
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodAddNetworkRule:
		var p protocol.AddNetworkRuleParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, changed, err := policy.AddNetworkRule(&s.pol, policy.NetworkRule{Action: p.Action, Host: p.Host, CIDR: p.CIDR, Ports: p.Ports, PortRanges: p.PortRanges})
		if err != nil {
			return protocol.Response{}, false, err
		}
		if !changed {
			s.addEventLocked("info", "duplicate network rule ignored (no-op)")
			return protocol.Response{OK: true}, false, nil
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", "desired network rule added")
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodUpdateNetworkRule:
		var p protocol.UpdateNetworkRuleParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, changed, err := policy.UpdateNetworkRule(&s.pol, p.ID, policy.NetworkRule{Action: p.Action, Host: p.Host, CIDR: p.CIDR, Ports: p.Ports, PortRanges: p.PortRanges})
		if err != nil {
			return protocol.Response{}, false, err
		}
		if !changed {
			s.addEventLocked("info", "network rule update ignored (no-op)")
			return protocol.Response{OK: true}, false, nil
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", "desired network rule "+p.ID+" updated")
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodRemoveNetRule:
		var p protocol.RemoveNetworkRuleParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, _, err := policy.RemoveNetworkRule(&s.pol, p.ID)
		if err != nil {
			return protocol.Response{}, false, err
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", "desired network rule "+p.ID+" removed")
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodAddPortForward:
		var p protocol.AddPortForwardParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, changed, err := policy.AddPortForward(&s.pol, policy.PortForward{HostPort: p.HostPort, GuestAddress: p.GuestAddress, GuestPort: p.GuestPort})
		if err != nil {
			return protocol.Response{}, false, err
		}
		if !changed {
			return protocol.Response{OK: true}, false, nil
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", fmt.Sprintf("desired port forward added: 127.0.0.1:%d", p.HostPort))
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodUpdatePortForward:
		var p protocol.UpdatePortForwardParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, changed, err := policy.UpdatePortForward(&s.pol, p.ID, policy.PortForward{HostPort: p.HostPort, GuestAddress: p.GuestAddress, GuestPort: p.GuestPort})
		if err != nil {
			return protocol.Response{}, false, err
		}
		if !changed {
			return protocol.Response{OK: true}, false, nil
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", "desired port forward "+p.ID+" updated")
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodRemovePortForward:
		var p protocol.RemovePortForwardParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, _, err := policy.RemovePortForward(&s.pol, p.ID)
		if err != nil {
			return protocol.Response{}, false, err
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", "desired port forward "+p.ID+" removed")
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodApplyPolicy:
		var p protocol.ApplyPolicyParams
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, changed, err := policy.ReplacePolicy(s.pol, p.Policy)
		if err != nil {
			return protocol.Response{}, false, err
		}
		if !changed {
			s.addEventLocked("info", "desired policy replacement is a no-op")
			return protocol.Response{OK: true}, false, nil
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", fmt.Sprintf("desired policy replaced (generation %d)", next.Generation))
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodAuthorizeUSB:
		var p protocol.USBSelector
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		if err := s.authorizeUSBLocked(p); err != nil {
			return protocol.Response{}, false, err
		}
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodRevokeUSB:
		var p protocol.USBSelector
		if err := decodeParams(raw, &p); err != nil {
			return protocol.Response{}, false, err
		}
		next, _, err := policy.RemoveUSBRulesMatching(&s.pol, policy.USBRule{Vendor: p.Vendor, Product: p.Product, Serial: p.Serial, Port: p.Port})
		if err != nil {
			return protocol.Response{}, false, err
		}
		if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
			return protocol.Response{}, false, fmt.Errorf("save policy: %w", err)
		}
		s.pol = next
		s.touchedLocked()
		s.addEventLocked("info", "desired USB authorization revoked")
		s.reconcileIfRunningLocked()
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodScanUSB:
		s.touchedLocked()
		s.addEventLocked("info", "USB scan requested")
		if s.state == protocol.StateRunning {
			ctx, cancel := s.currentCtxLocked(15 * time.Second)
			s.reconcileUSBOnlyLocked(ctx)
			cancel()
		}
		return protocol.Response{OK: true}, false, nil
	case protocol.MethodDestroy:
		if s.state != protocol.StateStopped || s.engine.Running() {
			return protocol.Response{}, false, errors.New("stop the VM before destroying the instance")
		}
		s.touchedLocked()
		s.addEventLocked("info", "destroy requested")
		return protocol.Response{OK: true}, true, nil
	default:
		return protocol.Response{}, false, fmt.Errorf("unknown control method %q", method)
	}
}

func (s *Supervisor) authorizeUSBLocked(sel protocol.USBSelector) error {
	// Validate the selector fields using policy normalization.
	probe := policy.USBRule{Vendor: sel.Vendor, Product: sel.Product, Serial: sel.Serial, Port: sel.Port}
	if _, err := policy.NormalizeUSBRule(probe); err != nil {
		return err
	}
	sel.Vendor = strings.ToLower(strings.TrimSpace(sel.Vendor))
	sel.Product = strings.ToLower(strings.TrimSpace(sel.Product))
	sel.Serial = strings.TrimSpace(sel.Serial)
	sel.Port = strings.TrimSpace(sel.Port)
	devices, err := s.engine.ScanUSB()
	if err != nil {
		return fmt.Errorf("scan USB devices: %w", err)
	}
	var matched []usb.Device
	for _, d := range devices {
		if !strings.EqualFold(d.Vendor, sel.Vendor) || !strings.EqualFold(d.Product, sel.Product) {
			continue
		}
		if sel.Serial != "" && d.Serial != sel.Serial {
			continue
		}
		if sel.Port != "" && d.Port != sel.Port {
			continue
		}
		matched = append(matched, d)
	}
	if len(matched) == 0 {
		return errors.New("USB device is no longer present; rescan and try again")
	}
	if len(matched) > 1 {
		return errors.New("USB selector matches multiple attached devices; rescan and select again")
	}
	rule := usb.ExactRule(matched[0])
	next, changed, err := policy.AddUSBRule(&s.pol, rule)
	if err != nil {
		return err
	}
	if !changed {
		s.addEventLocked("info", "duplicate USB rule ignored (no-op)")
		return nil
	}
	if err := store.SavePolicy(s.dataRoot, s.name, next); err != nil {
		return fmt.Errorf("save policy: %w", err)
	}
	s.pol = next
	s.touchedLocked()
	s.addEventLocked("info", "USB authorization added for "+matched[0].Port)
	s.reconcileIfRunningLocked()
	return nil
}

// resolveShareSource maps the special "cwd" share source to the working
// directory captured when this supervisor started. Ordinary sources are
// already absolute paths.
func (s *Supervisor) resolveShareSource(source string) (string, error) {
	if !policy.IsCWDSource(source) {
		return source, nil
	}
	if s.cwd == "" {
		return "", errors.New("cwd share source unavailable: supervisor working directory is unknown")
	}
	fi, err := os.Stat(s.cwd)
	if err != nil {
		return "", fmt.Errorf("cwd share source %s: %w", s.cwd, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("cwd share source %s is not a directory", s.cwd)
	}
	return s.cwd, nil
}

func (s *Supervisor) reconcileIfRunningLocked() {
	if s.state != protocol.StateRunning || !s.engine.Running() {
		return
	}
	ctx, cancel := s.currentCtxLocked(2 * time.Minute)
	defer cancel()
	s.reconcileLocked(ctx)
}

func (s *Supervisor) startLocked() (protocol.Response, bool, error) {
	if s.state == protocol.StateRunning && s.engine.Running() {
		return protocol.Response{OK: true}, false, nil
	}
	s.state = protocol.StateStarting
	s.lastErr = ""
	s.reconciled = false
	s.addEventLocked("info", "VM start requested")
	ctx, cancel := s.acceptContextLocked()
	defer cancel()
	pid, started, err := s.engine.Start(ctx, s.spec, s.pol, s.pol.Generation)
	if err != nil {
		s.state = protocol.StateFailed
		s.lastErr = err.Error()
		s.addEventLocked("error", "VM start failed: "+err.Error())
		return protocol.Response{}, false, err
	}
	s.state = protocol.StateRunning
	s.startedAt = started
	s.fsErrors = map[string]string{}
	s.usbErrors = map[string]string{}
	s.addEventLocked("info", fmt.Sprintf("VM started (QEMU pid %d)", pid))
	s.reconcileLocked(ctx)
	s.reconciled = true
	return protocol.Response{OK: true}, false, nil
}

func (s *Supervisor) stopLocked() (protocol.Response, bool, error) {
	if s.state == protocol.StateStopped && !s.engine.Running() {
		return protocol.Response{OK: true}, false, nil
	}
	s.state = protocol.StateStopping
	s.addEventLocked("info", "VM stop requested")
	ctx, cancel := s.currentCtxLocked(30 * time.Second)
	defer cancel()
	err := s.engine.Stop(ctx, s.pol, s.pol.Generation)
	s.state = protocol.StateStopped
	s.startedAt = time.Time{}
	s.reconciled = false
	s.fsErrors = map[string]string{}
	s.usbErrors = map[string]string{}
	if err != nil {
		s.lastErr = err.Error()
		s.addEventLocked("error", "VM stop failed: "+err.Error())
	} else {
		s.lastErr = ""
		s.addEventLocked("info", "VM stopped")
	}
	return protocol.Response{OK: err == nil}, false, err
}

func (s *Supervisor) reconcileLocked(ctx context.Context) {
	if s.state != protocol.StateRunning || !s.engine.Running() {
		return
	}
	p := s.pol.Clone()
	// 1. Network policy is updated first so tightened rules close live flows
	// before any guest-side filesystem/USB mutation begins.
	s.engine.SetNetworkPolicy(p, p.Generation)

	resolvedShares := make(map[string]policy.Share, len(p.Shares))
	resolvedList := make([]policy.Share, 0, len(p.Shares))
	unresolvedShares := map[string]bool{}
	for _, sh := range p.Shares {
		resolved, err := s.resolveShareSource(sh.Source)
		if err != nil {
			s.recordErrorLocked(sh.Name, err.Error())
			unresolvedShares[sh.Name] = true
			continue
		}
		sh.Source = resolved
		resolvedShares[sh.Name] = sh
		resolvedList = append(resolvedList, sh)
	}

	// Snapshot active state and current USB devices.
	activeSharesList := s.engine.ActiveShares()
	activeShares := make(map[string]ShareState, len(activeSharesList))
	for _, a := range activeSharesList {
		activeShares[a.Name] = a
	}
	devices, scanErr := s.engine.ScanUSB()
	if scanErr != nil {
		s.addEventLocked("error", "USB scan failed: "+scanErr.Error())
	}
	matchings := usb.MatchRules(p.USB, devices)
	ruleAmbig := map[string]bool{}
	for _, m := range matchings {
		ruleAmbig[m.Rule.ID] = m.Ambiguous
	}
	activeUSBList := s.engine.ActiveUSB()
	activeUSB := make(map[string]USBState, len(activeUSBList))
	for _, a := range activeUSBList {
		activeUSB[a.Port] = a
	}

	// 2. Revoke/downgrade filesystem grants that were removed or changed.
	names := make([]string, 0, len(activeShares))
	for name := range activeShares {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		a := activeShares[name]
		if unresolvedShares[name] {
			// Keep the old mount while showing the resolution error; a later
			// successful resolution will reconcile it.
			continue
		}
		want, ok := resolvedShares[name]
		if ok && want.Source == a.Source && want.Mode == a.Mode {
			s.recordErrorLocked(name, "")
			continue
		}
		if err := s.engine.RevokeShare(ctx, name); err != nil {
			s.recordErrorLocked(name, err.Error())
			continue
		}
		s.recordErrorLocked(name, "")
		delete(activeShares, name)
		s.addEventLocked("info", "filesystem grant revoked: "+name)
	}

	// 3. Revoke/downgrade USB grants no longer authorized or whose address changed.
	for _, a := range activeUSBList {
		d, present := findDevice(devices, a.Port)
		authorized := false
		if present {
			for _, m := range matchings {
				if m.Ambiguous {
					continue
				}
				for _, md := range m.Devices {
					if md.Port == d.Port {
						authorized = true
					}
				}
			}
		}
		if authorized && a.Bus == d.Bus && a.Dev == d.Dev {
			s.recordUSBErrorLocked(a.Port, "")
			continue
		}
		if err := s.engine.DetachUSB(ctx, a.Port); err != nil {
			s.recordUSBErrorLocked(a.Port, err.Error())
			continue
		}
		s.recordUSBErrorLocked(a.Port, "")
		delete(activeUSB, a.Port)
		s.addEventLocked("info", "USB grant detached: "+a.Port)
	}

	// 4. Add or upgrade filesystem grants after revocations.
	for _, sh := range resolvedList {
		if _, stillActive := activeShares[sh.Name]; stillActive {
			continue
		}
		if err := s.engine.MountShare(ctx, sh); err != nil {
			s.recordErrorLocked(sh.Name, err.Error())
			continue
		}
		s.recordErrorLocked(sh.Name, "")
		s.addEventLocked("info", fmt.Sprintf("filesystem grant mounted: %s (%s)", sh.Name, sh.Mode))
	}

	// 5. Attach authorized present USB devices.
	for _, d := range devices {
		auth := false
		ambiguousOnly := false
		for _, m := range matchings {
			matchesThis := false
			for _, md := range m.Devices {
				if md.Port == d.Port {
					matchesThis = true
					break
				}
			}
			if !matchesThis {
				continue
			}
			if m.Ambiguous {
				ambiguousOnly = true
				continue
			}
			auth = true
		}
		if !auth {
			if ambiguousOnly {
				s.recordUSBErrorLocked(d.Port, "ambiguous USB rule matches multiple attached devices")
			} else {
				s.recordUSBErrorLocked(d.Port, "")
			}
			continue
		}
		if a, ok := activeUSB[d.Port]; ok && a.Bus == d.Bus && a.Dev == d.Dev {
			s.recordUSBErrorLocked(d.Port, "")
			continue
		}
		if _, ok := activeUSB[d.Port]; ok {
			continue // failed detach; retried on a later mutation/tick
		}
		if err := s.engine.AttachUSB(ctx, d); err != nil {
			s.recordUSBErrorLocked(d.Port, err.Error())
			continue
		}
		s.recordUSBErrorLocked(d.Port, "")
		s.addEventLocked("info", "USB device attached: "+d.Port)
	}
}

func (s *Supervisor) reconcileUSBOnlyLocked(ctx context.Context) {
	if s.state != protocol.StateRunning || !s.engine.Running() {
		return
	}
	devices, err := s.engine.ScanUSB()
	if err != nil {
		s.addEventLocked("error", "USB scan failed: "+err.Error())
		return
	}
	matchings := usb.MatchRules(s.pol.USB, devices)
	activeList := s.engine.ActiveUSB()
	activeByPort := make(map[string]USBState, len(activeList))
	for _, a := range activeList {
		activeByPort[a.Port] = a
	}
	// Detach devices that are gone, unauthorized, or changed address.
	for _, a := range activeList {
		d, present := findDevice(devices, a.Port)
		authorized := false
		if present {
			authorized, _ = deviceAuthorization(matchings, d.Port)
		}
		if authorized && a.Bus == d.Bus && a.Dev == d.Dev {
			s.recordUSBErrorLocked(a.Port, "")
			continue
		}
		if err := s.engine.DetachUSB(ctx, a.Port); err != nil {
			s.recordUSBErrorLocked(a.Port, err.Error())
			continue
		}
		s.recordUSBErrorLocked(a.Port, "")
		delete(activeByPort, a.Port)
		s.addEventLocked("info", "USB grant detached: "+a.Port)
	}
	for _, d := range devices {
		auth, ambiguousOnly := deviceAuthorization(matchings, d.Port)
		if !auth {
			if ambiguousOnly {
				s.recordUSBErrorLocked(d.Port, "ambiguous USB rule matches multiple attached devices")
			} else {
				s.recordUSBErrorLocked(d.Port, "")
			}
			continue
		}
		if a, ok := activeByPort[d.Port]; ok && a.Bus == d.Bus && a.Dev == d.Dev {
			s.recordUSBErrorLocked(d.Port, "")
			continue
		}
		if _, ok := activeByPort[d.Port]; ok {
			continue
		}
		if err := s.engine.AttachUSB(ctx, d); err != nil {
			s.recordUSBErrorLocked(d.Port, err.Error())
			continue
		}
		s.recordUSBErrorLocked(d.Port, "")
		s.addEventLocked("info", "USB device attached: "+d.Port)
	}
}

func findDevice(devices []usb.Device, port string) (usb.Device, bool) {
	for _, d := range devices {
		if d.Port == port {
			return d, true
		}
	}
	return usb.Device{}, false
}

// deviceAuthorization returns whether a device has at least one non-ambiguous
// rule match, and whether at least one ambiguous rule matched it.
func deviceAuthorization(matchings []usb.Matching, port string) (authorized, ambiguousOnly bool) {
	for _, m := range matchings {
		matched := false
		for _, d := range m.Devices {
			if d.Port == port {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if m.Ambiguous {
			ambiguousOnly = true
		} else {
			authorized = true
		}
	}
	return authorized, ambiguousOnly && !authorized
}

func (s *Supervisor) snapshotLocked() *protocol.Snapshot {
	if s.state == protocol.StateRunning && !s.engine.Running() {
		s.handleUnexpectedExitLocked()
	}
	p := s.pol.Clone()
	snap := &protocol.Snapshot{
		Instance:       s.spec,
		VMState:        s.state,
		SupervisorPID:  os.Getpid(),
		QemuPID:        s.engine.QemuPID(),
		Generation:     p.Generation,
		Policy:         p,
		Items:          []protocol.ItemStatus{},
		USBDevices:     []protocol.USBDevice{},
		Events:         []protocol.Event{},
		Error:          s.lastErr,
		Reconciled:     s.reconciled,
		RuntimeDir:     paths.RuntimeInstanceDir(s.runtimeRoot, s.name),
		InstanceDir:    paths.InstanceDir(s.dataRoot, s.name),
		QMPPath:        paths.QMPSocket(s.runtimeRoot, s.name),
		ControlPath:    paths.ControlSocket(s.runtimeRoot, s.name),
		LastMutationAt: s.lastMutationAt,
	}
	if s.state == protocol.StateRunning && !s.startedAt.IsZero() {
		snap.UptimeSeconds = int64(time.Since(s.startedAt).Seconds())
	}
	activeSharesList := s.engine.ActiveShares()
	activeShares := make(map[string]ShareState, len(activeSharesList))
	for _, a := range activeSharesList {
		activeShares[a.Name] = a
	}
	// Filesystem items.
	for _, sh := range p.Shares {
		item := protocol.ItemStatus{Kind: "filesystem", ID: sh.ID, Name: sh.Name, Desired: string(sh.Mode) + " " + sh.Source}
		active, has := activeShares[sh.Name]
		resolved, resolveErr := s.resolveShareSource(sh.Source)
		switch {
		case s.fsErrors[sh.Name] != "":
			item.State = "failed"
			item.Error = s.fsErrors[sh.Name]
			if has {
				item.Actual = "mounted " + string(active.Mode) + " " + active.Source
			} else {
				item.Actual = "not mounted"
			}
		case resolveErr != nil:
			item.State = "failed"
			item.Error = resolveErr.Error()
			if has {
				item.Actual = "mounted " + string(active.Mode) + " " + active.Source
			} else {
				item.Actual = "not mounted"
			}
		case has && active.Source == resolved && active.Mode == sh.Mode:
			item.State = "mounted"
			item.Actual = "mounted " + string(active.Mode) + " " + active.Source
		default:
			item.State = "pending"
			item.Actual = "pending"
		}
		snap.Items = append(snap.Items, item)
	}
	// Active shares no longer desired (failed revocation or mid-reconcile).
	desiredNames := map[string]bool{}
	for _, sh := range p.Shares {
		desiredNames[sh.Name] = true
	}
	extraNames := make([]string, 0)
	for name := range activeShares {
		if !desiredNames[name] {
			extraNames = append(extraNames, name)
		}
	}
	sort.Strings(extraNames)
	for _, name := range extraNames {
		a := activeShares[name]
		item := protocol.ItemStatus{
			Kind: "filesystem", ID: "removed-" + name, Name: name,
			Desired: "(removed)", Actual: "mounted " + string(a.Mode) + " " + a.Source, State: "revoking",
		}
		if e := s.fsErrors[name]; e != "" {
			item.State = "failed"
			item.Error = e
		}
		snap.Items = append(snap.Items, item)
	}
	// Network items.
	for _, r := range p.Network {
		item := protocol.ItemStatus{Kind: "network", ID: r.ID, Desired: networkTarget(r)}
		if s.state == protocol.StateRunning {
			item.State = "active"
			item.Actual = "active"
			item.Flows = s.engine.RuleFlowCount(r.ID)
		} else {
			item.State = "pending"
			item.Actual = "saved (VM stopped)"
		}
		snap.ActiveFlows += item.Flows
		snap.Items = append(snap.Items, item)
	}
	// Port-forward listener states.
	forwardStates := s.engine.PortForwardStates(p)
	stateByPort := make(map[int]PortForwardState, len(forwardStates))
	for _, state := range forwardStates {
		stateByPort[state.HostPort] = state
	}
	for _, f := range p.PortForwards {
		item := protocol.ItemStatus{Kind: "port_forward", ID: f.ID, Desired: f.String()}
		state := stateByPort[f.HostPort]
		switch {
		case s.state != protocol.StateRunning:
			item.State = "pending"
			item.Actual = "saved (VM stopped)"
		case state.Active:
			item.State = "active"
			item.Actual = "listening on 127.0.0.1:" + fmt.Sprint(f.HostPort)
		case state.Error != "":
			item.State = "failed"
			item.Error = state.Error
			item.Actual = "listener failed"
		default:
			item.State = "pending"
			item.Actual = "listener not active"
		}
		snap.Items = append(snap.Items, item)
	}
	// USB scan and table.
	devices, scanErr := s.engine.ScanUSB()
	if scanErr != nil && snap.Error == "" {
		snap.Error = "USB scan failed: " + scanErr.Error()
	}
	matchings := usb.MatchRules(p.USB, devices)
	ruleAmbiguous := map[string]bool{}
	ruleMatchedCount := map[string]int{}
	for _, m := range matchings {
		ruleAmbiguous[m.Rule.ID] = m.Ambiguous
		ruleMatchedCount[m.Rule.ID] = len(m.Devices)
	}
	activeUSBList := s.engine.ActiveUSB()
	activeUSB := make(map[string]USBState, len(activeUSBList))
	for _, a := range activeUSBList {
		activeUSB[a.Port] = a
	}
	seenPorts := map[string]bool{}
	sort.Slice(devices, func(i, j int) bool { return devices[i].Port < devices[j].Port })
	for _, d := range devices {
		seenPorts[d.Port] = true
		dev, errMsg := s.deviceRowLocked(d, matchings, activeUSB, ruleAmbiguous)
		if errMsg != "" {
			dev.Error = errMsg
		}
		snap.USBDevices = append(snap.USBDevices, dev)
	}
	// Absent authorized rule rows.
	for _, m := range matchings {
		if len(m.Devices) != 0 {
			continue
		}
		r := m.Rule
		snap.USBDevices = append(snap.USBDevices, protocol.USBDevice{
			Present: false, PresentRule: true, Port: r.Port, RuleID: r.ID, RuleIDs: []string{r.ID},
			Vendor: r.Vendor, Product: r.Product, Serial: r.Serial,
			Authorized: true, State: "allowed, absent",
		})
	}
	// Active QEMU USB devices whose host port disappeared or failed detach.
	var unknownPorts []string
	for port := range activeUSB {
		if !seenPorts[port] {
			unknownPorts = append(unknownPorts, port)
		}
	}
	sort.Strings(unknownPorts)
	for _, port := range unknownPorts {
		e := s.usbErrors[port]
		if e == "" {
			e = "host device absent but QEMU device is still attached"
		}
		snap.USBDevices = append(snap.USBDevices, protocol.USBDevice{
			Present: false, Port: port, Authorized: false, Attached: true,
			State: "error", Error: e, Vendor: "----", Product: "----",
		})
	}
	// USB policy item statuses (for Status tab and error count).
	for _, m := range matchings {
		r := m.Rule
		label := fmt.Sprintf("%s:%s serial=%s port=%s", r.Vendor, r.Product, dash(r.Serial), dash(r.Port))
		item := protocol.ItemStatus{Kind: "usb", ID: r.ID, Name: label, Desired: label}
		attached := false
		portErr := ""
		if m.Ambiguous {
			item.State = "failed"
			item.Actual = fmt.Sprintf("ambiguous (%d devices)", len(m.Devices))
			item.Error = "ambiguous USB rule matches multiple attached devices"
		} else if len(m.Devices) == 0 {
			item.State = "allowed, absent"
			item.Actual = "allowed, absent"
		} else {
			d := m.Devices[0]
			a, ok := activeUSB[d.Port]
			attached = ok && a.Bus == d.Bus && a.Dev == d.Dev
			portErr = s.usbErrors[d.Port]
			if portErr != "" {
				item.State = "failed"
				item.Actual = "attach error"
				item.Error = portErr
			} else if attached {
				item.State = "attached"
				item.Actual = "attached " + d.Port + " " + d.DevicePath
			} else if s.state == protocol.StateRunning {
				item.State = "allowed"
				item.Actual = "allowed (not attached)"
			} else {
				item.State = "allowed"
				item.Actual = "allowed (VM stopped)"
			}
		}
		snap.Items = append(snap.Items, item)
	}
	// Copy the most recent 100 events.
	if len(s.events) > 100 {
		snap.Events = append(snap.Events, s.events[len(s.events)-100:]...)
	} else {
		snap.Events = append(snap.Events, s.events...)
	}
	return snap
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (s *Supervisor) deviceRowLocked(d usb.Device, matchings []usb.Matching, activeUSB map[string]USBState, ruleAmbiguous map[string]bool) (protocol.USBDevice, string) {
	dev := protocol.USBDevice{
		Present: true, Port: d.Port, Vendor: d.Vendor, Product: d.Product, Serial: d.Serial,
		ProductName: d.ProductName, Manufacturer: d.Manufacturer, Bus: d.Bus, Dev: d.Dev,
		HID: d.HID, Storage: d.Storage, Mounted: d.Mounted, DevicePath: d.DevicePath,
	}
	var ruleIDs []string
	ambiguousMatched := false
	for _, m := range matchings {
		matched := false
		for _, md := range m.Devices {
			if md.Port == d.Port {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if m.Ambiguous {
			ambiguousMatched = true
			continue
		}
		ruleIDs = append(ruleIDs, m.Rule.ID)
	}
	dev.Authorized = len(ruleIDs) > 0
	dev.RuleIDs = ruleIDs
	if len(ruleIDs) > 0 {
		dev.RuleID = ruleIDs[0]
	}
	a, activeOK := activeUSB[d.Port]
	attached := activeOK && a.Bus == d.Bus && a.Dev == d.Dev
	dev.Attached = attached
	if attached {
		dev.AttachedRules = append([]string(nil), ruleIDs...)
	}
	portErr := s.usbErrors[d.Port]
	switch {
	case !dev.Authorized && attached:
		dev.State = "error"
		dev.Error = "device is still attached while unauthorized"
		if portErr != "" {
			dev.Error += ": " + portErr
		}
	case !dev.Authorized && ambiguousMatched:
		dev.State = "error"
		dev.Error = "ambiguous USB rule matches multiple attached devices"
	case !dev.Authorized:
		dev.State = "not allowed"
		if portErr != "" {
			dev.Error = portErr
		}
	case portErr != "":
		dev.State = "error"
		dev.Error = portErr
	case attached:
		dev.State = "attached"
	case s.state == protocol.StateRunning:
		dev.State = "allowed"
		dev.Error = "allowed, not attached"
	default:
		dev.State = "allowed"
	}
	return dev, ""
}

func networkTarget(r policy.NetworkRule) string {
	action := r.Action
	if action == "" {
		action = policy.NetworkAllow
	}
	kind := "network"
	target := r.CIDR
	if r.Host != "" {
		kind = "host"
		target = r.Host
	}
	return fmt.Sprintf("%s %s %s ports %s", action, kind, target, r.PortsString())
}
