package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"omp-sandbox/internal/policy"
)

const (
	maxHTTPHeader = 32 * 1024
	maxTLSHello   = 16 * 1024
)

// Resolver and Dialer are injectable for tests. The dialer is always called
// with an already validated numeric address; no second DNS lookup is performed.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type Egress struct {
	resolver Resolver
	dialer   Dialer

	mu        sync.RWMutex
	pol       policy.Policy
	gen       uint64
	flows     map[uint64]*flow
	nextFlow  uint64
	proxyLn   net.Listener
	dnsLn     net.Listener
	proxyPath string
	dnsPath   string
	wg        sync.WaitGroup
}

type flow struct {
	id       uint64
	conn     net.Conn
	upstream net.Conn
	host     string
	cidrIP   netip.Addr
	remoteIP netip.Addr
	port     int
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewEgress(resolver Resolver, dialer Dialer) *Egress {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 15 * time.Second}
	}
	return &Egress{
		resolver: resolver,
		dialer:   dialer,
		pol:      policy.Empty(),
		flows:    make(map[uint64]*flow),
	}
}

func (e *Egress) SetPolicy(p policy.Policy, gen uint64) {
	p = p.Clone()
	e.mu.Lock()
	e.pol = p
	e.gen = gen
	var closing []net.Conn
	for id, f := range e.flows {
		if !flowAllowed(p, f) {
			f.cancel()
			closing = append(closing, f.conn)
			if f.upstream != nil {
				closing = append(closing, f.upstream)
			}
			delete(e.flows, id)
		}
	}
	e.mu.Unlock()
	for _, c := range closing {
		if c != nil {
			_ = c.Close()
		}
	}
}

func flowAllowed(p policy.Policy, f *flow) bool {
	if f.host != "" && policy.HostAllowed(p, f.host, f.port) {
		return true
	}
	if f.cidrIP.IsValid() {
		if _, ok := policy.CIDRAllowed(p, f.cidrIP, f.port); ok {
			return true
		}
	}
	if f.remoteIP.IsValid() {
		if _, ok := policy.CIDRAllowed(p, f.remoteIP, f.port); ok {
			return true
		}
	}
	return false
}

func (e *Egress) ActiveFlows() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.flows)
}

// RuleFlowCount returns active flows that the given current rule permits.
func (e *Egress) RuleFlowCount(ruleID string) int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var rule *policy.NetworkRule
	for i := range e.pol.Network {
		if e.pol.Network[i].ID == ruleID {
			rule = &e.pol.Network[i]
			break
		}
	}
	if rule == nil {
		return 0
	}
	n := 0
	for _, f := range e.flows {
		if ruleAllowsFlow(*rule, f) {
			n++
		}
	}
	return n
}

func ruleAllowsFlow(r policy.NetworkRule, f *flow) bool {
	if f.host != "" && policy.RuleMatchesHostPort(r, f.host, f.port) {
		return true
	}
	if f.cidrIP.IsValid() && policy.RuleMatchesCIDRPort(r, f.cidrIP, f.port) {
		return true
	}
	if f.remoteIP.IsValid() && policy.RuleMatchesCIDRPort(r, f.remoteIP, f.port) {
		return true
	}
	return false
}

// Start binds the two host-only Unix sockets. The supervisor holds the
// per-instance lock and is the only process permitted to replace stale paths.
func (e *Egress) Start(proxyPath, dnsPath string) error {
	if err := e.startProxy(proxyPath); err != nil {
		return err
	}
	if err := e.startDNS(dnsPath); err != nil {
		_ = e.stopProxy()
		return err
	}
	return nil
}

func (e *Egress) startProxy(path string) error {
	e.mu.Lock()
	if e.proxyLn != nil {
		e.mu.Unlock()
		return errors.New("proxy already listening")
	}
	e.mu.Unlock()
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	e.mu.Lock()
	e.proxyLn = ln
	e.proxyPath = path
	e.mu.Unlock()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			e.wg.Add(1)
			go func() {
				defer e.wg.Done()
				e.handleProxy(c)
			}()
		}
	}()
	return nil
}

func (e *Egress) startDNS(path string) error {
	e.mu.Lock()
	if e.dnsLn != nil {
		e.mu.Unlock()
		return errors.New("DNS gateway already listening")
	}
	e.mu.Unlock()
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	e.mu.Lock()
	e.dnsLn = ln
	e.dnsPath = path
	e.mu.Unlock()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			e.wg.Add(1)
			go func() {
				defer e.wg.Done()
				e.handleDNS(c)
			}()
		}
	}()
	return nil
}

func (e *Egress) stopProxy() error {
	e.mu.Lock()
	ln := e.proxyLn
	e.proxyLn = nil
	if e.proxyPath != "" {
		_ = os.Remove(e.proxyPath)
		e.proxyPath = ""
	}
	e.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (e *Egress) stopDNS() error {
	e.mu.Lock()
	ln := e.dnsLn
	e.dnsLn = nil
	if e.dnsPath != "" {
		_ = os.Remove(e.dnsPath)
		e.dnsPath = ""
	}
	e.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// Stop closes listeners and all flows. It leaves the policy/generation in
// place so a subsequent Start begins with the current desired rules.
func (e *Egress) Stop() error {
	err1 := e.stopProxy()
	err2 := e.stopDNS()
	e.mu.Lock()
	var closing []net.Conn
	for id, f := range e.flows {
		f.cancel()
		closing = append(closing, f.conn)
		if f.upstream != nil {
			closing = append(closing, f.upstream)
		}
		delete(e.flows, id)
	}
	e.mu.Unlock()
	for _, c := range closing {
		if c != nil {
			_ = c.Close()
		}
	}
	if err1 != nil && !errors.Is(err1, net.ErrClosed) {
		return err1
	}
	if err2 != nil && !errors.Is(err2, net.ErrClosed) {
		return err2
	}
	return nil
}

func (e *Egress) currentPolicy() policy.Policy {
	e.mu.RLock()
	p := e.pol.Clone()
	e.mu.RUnlock()
	return p
}

func (e *Egress) currentGen() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.gen
}

// registerFlow checks the current policy and creates a tracked flow atomically.
func (e *Egress) registerFlow(conn net.Conn, host string, cidrIP, remoteIP netip.Addr, port int) (*flow, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	fctx, cancel := context.WithCancel(context.Background())
	f := &flow{conn: conn, host: host, cidrIP: cidrIP, remoteIP: remoteIP, port: port, ctx: fctx, cancel: cancel}
	if !flowAllowed(e.pol, f) {
		cancel()
		return nil, false
	}
	e.nextFlow++
	f.id = e.nextFlow
	e.flows[f.id] = f
	return f, true
}

func (e *Egress) attachUpstream(f *flow, up net.Conn) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.flows[f.id] != f {
		_ = up.Close()
		return false
	}
	select {
	case <-f.ctx.Done():
		delete(e.flows, f.id)
		_ = up.Close()
		return false
	default:
	}
	f.upstream = up
	return true
}

func (e *Egress) unregisterFlow(f *flow) {
	if f == nil {
		return
	}
	e.mu.Lock()
	if e.flows[f.id] == f {
		delete(e.flows, f.id)
	}
	e.mu.Unlock()
	f.cancel()
}

func (e *Egress) handleProxy(conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	br := bufio.NewReaderSize(conn, maxHTTPHeader+1024)
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	header, err := readHeaderCapped(br, maxHTTPHeader)
	if err != nil {
		writeHTTPError(conn, 400, "Bad Request")
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	reqLine, headers, err := parseHTTPHeader(header)
	if err != nil {
		writeHTTPError(conn, 400, "Bad Request")
		return
	}
	parts := strings.Fields(reqLine)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		writeHTTPError(conn, 400, "Bad Request")
		return
	}
	method, target := parts[0], parts[1]
	if strings.HasPrefix(target, "/") {
		writeHTTPError(conn, 400, "proxy requests must use CONNECT or absolute-form HTTP")
		return
	}
	if method == "CONNECT" {
		e.handleConnect(ctx, conn, br, target)
		return
	}
	e.handleAbsoluteHTTP(ctx, conn, br, method, target, headers, header)
}

func (e *Egress) handleAbsoluteHTTP(ctx context.Context, conn net.Conn, br *bufio.Reader, method, target string, headers httpHeaders, header []byte) {
	if method == "" {
		writeHTTPError(conn, 400, "Bad Request")
		return
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil {
		writeHTTPError(conn, 400, "absolute-form http:// URI required")
		return
	}
	host := u.Hostname()
	port := 80
	if ps := u.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			writeHTTPError(conn, 400, "invalid port")
			return
		}
		port = n
	}
	if h, ok := headers.Get("host"); ok {
		hh, hp, ok := parseAuthorityLoose(h)
		if !ok || !strings.EqualFold(hh, host) || (hp != 0 && hp != port) {
			writeHTTPError(conn, 400, "Host header is inconsistent with request URI")
			return
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.Is4() {
			writeHTTPError(conn, 403, "IPv6 is disabled")
			return
		}
		p := e.currentPolicy()
		if _, ok := policy.CIDRAllowed(p, ip, port); !ok {
			writeHTTPError(conn, 403, "destination is not allowed")
			return
		}
		f, ok := e.registerFlow(conn, "", ip, ip, port)
		if !ok {
			writeHTTPError(conn, 403, "destination is not allowed")
			return
		}
		defer e.unregisterFlow(f)
		up, err := e.dialer.DialContext(f.ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		if err != nil {
			writeHTTPError(conn, 502, "upstream dial failed")
			return
		}
		if !e.attachUpstream(f, up) {
			return
		}
		defer up.Close()
		relay(conn, up, io.MultiReader(bytes.NewReader(header), br))
		return
	}
	normHost, err := policy.NormalizeHost(host)
	if err != nil || strings.HasPrefix(normHost, "*.") {
		writeHTTPError(conn, 403, "invalid or disallowed hostname")
		return
	}
	p := e.currentPolicy()
	if !policy.HostAllowed(p, normHost, port) {
		writeHTTPError(conn, 403, "destination is not allowed")
		return
	}
	up, f, code, err := e.resolveAndDial(ctx, conn, normHost, netip.Addr{}, port)
	if err != nil {
		writeHTTPError(conn, code, err.Error())
		return
	}
	defer e.unregisterFlow(f)
	defer up.Close()
	relay(conn, up, io.MultiReader(bytes.NewReader(header), br))
}

func (e *Egress) handleConnect(ctx context.Context, conn net.Conn, br *bufio.Reader, authority string) {
	host, port, ok := parseAuthorityStrict(authority)
	if !ok {
		writeHTTPError(conn, 400, "CONNECT requires host:port")
		return
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.Is4() {
			writeHTTPError(conn, 403, "IPv6 is disabled")
			return
		}
		p := e.currentPolicy()
		if _, ok := policy.CIDRAllowed(p, ip, port); ok {
			f, ok := e.registerFlow(conn, "", ip, ip, port)
			if !ok {
				writeHTTPError(conn, 403, "destination is not allowed")
				return
			}
			defer e.unregisterFlow(f)
			up, err := e.dialer.DialContext(f.ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
			if err != nil {
				writeHTTPError(conn, 502, "upstream dial failed")
				return
			}
			if !e.attachUpstream(f, up) {
				return
			}
			defer up.Close()
			if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
			relay(conn, up, br)
			return
		}
		e.handleConnectIPInspect(ctx, conn, br, ip, port)
		return
	}
	normHost, err := policy.NormalizeHost(host)
	if err != nil || strings.HasPrefix(normHost, "*.") {
		writeHTTPError(conn, 403, "invalid or disallowed hostname")
		return
	}
	p := e.currentPolicy()
	if !policy.HostAllowed(p, normHost, port) {
		writeHTTPError(conn, 403, "destination is not allowed")
		return
	}
	up, f, code, err := e.resolveAndDial(ctx, conn, normHost, netip.Addr{}, port)
	if err != nil {
		writeHTTPError(conn, code, err.Error())
		return
	}
	defer e.unregisterFlow(f)
	defer up.Close()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	relay(conn, up, br)
}

// handleConnectIPInspect implements the CONNECT-IP + SNI/Host inspection path.
// No CIDR rule matched, so the proxy first acknowledges CONNECT and then parses
// a bounded prefix of the application stream. It connects to the resolved
// hostname (not the original destination) only after a hostname rule allows it.
func (e *Egress) handleConnectIPInspect(ctx context.Context, conn net.Conn, br *bufio.Reader, originalIP netip.Addr, port int) {
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	inspected, host, err := sniffInitialHost(br, port)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || host == "" {
		return
	}
	normHost, err := policy.NormalizeHost(host)
	if err != nil || strings.HasPrefix(normHost, "*.") {
		return
	}
	p := e.currentPolicy()
	if !policy.HostAllowed(p, normHost, port) {
		return
	}
	up, f, _, err := e.resolveAndDial(ctx, conn, normHost, netip.Addr{}, port)
	if err != nil {
		return
	}
	defer e.unregisterFlow(f)
	defer up.Close()
	relay(conn, up, io.MultiReader(bytes.NewReader(inspected), br))
}

// resolveAndDial resolves once, validates every candidate against the live
// policy, registers the flow, then dials only numeric addresses.
func (e *Egress) resolveAndDial(ctx context.Context, conn net.Conn, host string, cidrIP netip.Addr, port int) (net.Conn, *flow, int, error) {
	p := e.currentPolicy()
	if host != "" && !policy.HostAllowed(p, host, port) {
		return nil, nil, 403, errors.New("destination is not allowed")
	}
	var addrs []netip.Addr
	var err error
	if host != "" {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		addrs, err = e.resolver.LookupNetIP(rctx, "ip", host)
		cancel()
		if err != nil {
			return nil, nil, 502, errors.New("hostname resolution failed")
		}
	} else {
		addrs = []netip.Addr{cidrIP}
	}
	candidates := make([]netip.Addr, 0, len(addrs))
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.Unmap()
		if !a.Is4() || seen[a] {
			continue
		}
		seen[a] = true
		if !isGlobalIPv4(a) {
			p := e.currentPolicy()
			if _, ok := policy.CIDRAllowed(p, a, port); !ok {
				continue
			}
		}
		candidates = append(candidates, a)
	}
	if len(candidates) == 0 {
		return nil, nil, 403, errors.New("resolved address is not allowed")
	}
	var lastErr error
	for _, ip := range candidates {
		f, ok := e.registerFlow(conn, host, cidrIP, ip, port)
		if !ok {
			return nil, nil, 403, errors.New("destination is not allowed")
		}
		up, derr := e.dialer.DialContext(f.ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		if derr != nil {
			e.unregisterFlow(f)
			lastErr = derr
			continue
		}
		if !e.attachUpstream(f, up) {
			return nil, nil, 403, errors.New("destination is not allowed")
		}
		return up, f, 200, nil
	}
	_ = lastErr
	return nil, nil, 502, errors.New("upstream dial failed")
}

// isGlobalIPv4 applies the default hostname-rule destination filter.
func isGlobalIPv4(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Additional non-public IPv4 ranges: CGNAT, documentation/benchmark, broadcast.
	for _, pfx := range []string{
		"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
	} {
		p := netip.MustParsePrefix(pfx)
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func readHeaderCapped(br *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		line, err := br.ReadSlice('\n')
		if len(out)+len(line) > max {
			return nil, errors.New("header exceeds limit")
		}
		out = append(out, line...)
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			return nil, err
		}
		if bytes.HasSuffix(out, []byte("\r\n\r\n")) || bytes.HasSuffix(out, []byte("\n\n")) {
			return out, nil
		}
	}
}

type httpHeaders map[string][]string

func (h httpHeaders) Get(name string) (string, bool) {
	vs := h[strings.ToLower(name)]
	if len(vs) == 0 {
		return "", false
	}
	return vs[0], true
}

func parseHTTPHeader(header []byte) (string, httpHeaders, error) {
	text := string(header)
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) == 0 || lines[0] == "" {
		return "", nil, errors.New("empty request")
	}
	first := lines[0]
	h := httpHeaders{}
	ended := false
	for _, line := range lines[1:] {
		if line == "" {
			ended = true
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			return "", nil, errors.New("obsolete header folding")
		}
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			return "", nil, errors.New("malformed header")
		}
		name := strings.ToLower(strings.TrimSpace(line[:i]))
		if name == "" {
			return "", nil, errors.New("empty header name")
		}
		val := strings.TrimSpace(line[i+1:])
		h[name] = append(h[name], val)
	}
	if !ended {
		return "", nil, errors.New("incomplete header")
	}
	if len(h["host"]) > 1 {
		return "", nil, errors.New("multiple Host headers")
	}
	return first, h, nil
}

func parseAuthorityStrict(a string) (string, int, bool) {
	if strings.ContainsAny(a, "/?#@ \t\r\n") {
		return "", 0, false
	}
	i := strings.LastIndexByte(a, ':')
	if i <= 0 || i == len(a)-1 {
		return "", 0, false
	}
	host := a[:i]
	port, err := strconv.Atoi(a[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	if strings.Contains(host, ":") {
		return "", 0, false // IPv6 is not supported; bare IPv4/hostname only
	}
	return host, port, true
}

func parseAuthorityLoose(a string) (string, int, bool) {
	a = strings.TrimSpace(a)
	if a == "" || strings.ContainsAny(a, "/?#@ \t\r\n") {
		return "", 0, false
	}
	if strings.HasPrefix(a, "[") {
		return "", 0, false
	}
	i := strings.LastIndexByte(a, ':')
	if i < 0 {
		return a, 0, true
	}
	port, err := strconv.Atoi(a[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return a[:i], port, true
}

func writeHTTPError(conn net.Conn, code int, text string) {
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", code, text)
}

// relay copies both directions. A half-close is propagated when supported; if
// the peer does not finish, both sides are closed after a bounded grace period.
func relay(client net.Conn, upstream net.Conn, clientSrc io.Reader) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientSrc)
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
	_ = client.Close()
	_ = upstream.Close()
}

type closeWriter interface{ CloseWrite() error }

func closeWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

func sniffInitialHost(br *bufio.Reader, port int) ([]byte, string, error) {
	first, err := br.Peek(1)
	if err != nil {
		return nil, "", err
	}
	if first[0] == 0x16 {
		return sniffTLS(br)
	}
	header, err := readHeaderCapped(br, maxHTTPHeader)
	if err != nil {
		return nil, "", err
	}
	reqLine, headers, err := parseHTTPHeader(header)
	if err != nil {
		return nil, "", err
	}
	parts := strings.Fields(reqLine)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		return nil, "", errors.New("malformed HTTP request")
	}
	hostHdr, ok := headers.Get("host")
	if !ok {
		return nil, "", errors.New("missing Host")
	}
	h, hp, ok := parseAuthorityLoose(hostHdr)
	if !ok || (hp != 0 && hp != port) {
		return nil, "", errors.New("invalid Host header")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil, "", errors.New("Host is not a hostname")
	}
	return header, h, nil
}

func sniffTLS(br *bufio.Reader) ([]byte, string, error) {
	var raw, hs []byte
	const maxRaw = maxTLSHello
	for len(raw) < maxRaw {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(br, hdr); err != nil {
			return raw, "", err
		}
		if hdr[0] != 0x16 || hdr[1] != 0x03 {
			return raw, "", errors.New("not a TLS handshake record")
		}
		rlen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if rlen <= 0 || rlen > 0x4000 || len(raw)+5+rlen > maxRaw {
			return raw, "", errors.New("TLS ClientHello exceeds inspection limit")
		}
		payload := make([]byte, rlen)
		if _, err := io.ReadFull(br, payload); err != nil {
			return raw, "", err
		}
		raw = append(raw, hdr...)
		raw = append(raw, payload...)
		hs = append(hs, payload...)
		if len(hs) < 4 {
			continue
		}
		if hs[0] != 0x01 {
			return raw, "", errors.New("not a ClientHello")
		}
		hlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if hlen < 4 || hlen > maxTLSHello-4 {
			return raw, "", errors.New("ClientHello length invalid")
		}
		if len(hs) >= 4+hlen {
			sni, err := parseClientHelloSNI(hs[:4+hlen])
			if err != nil {
				return raw, "", err
			}
			return raw, sni, nil
		}
	}
	return raw, "", errors.New("TLS ClientHello exceeds inspection limit")
}

// parseClientHelloSNI parses a complete TLS handshake message beginning with
// the ClientHello handshake header. SNI host_name is mandatory for this proxy.
func parseClientHelloSNI(hs []byte) (string, error) {
	if len(hs) < 4 || hs[0] != 0x01 {
		return "", errors.New("not a ClientHello")
	}
	hlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hlen != len(hs)-4 || hlen < 38 {
		return "", errors.New("ClientHello length mismatch")
	}
	b := hs[4:]
	// version(2) random(32)
	if len(b) < 34 {
		return "", errors.New("short ClientHello")
	}
	off := 34
	if off+1 > len(b) {
		return "", errors.New("short session id")
	}
	sidLen := int(b[off])
	off += 1 + sidLen
	if off+2 > len(b) {
		return "", errors.New("short cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2 + csLen
	if csLen == 0 || off+1 > len(b) {
		return "", errors.New("invalid cipher suites")
	}
	compLen := int(b[off])
	off += 1 + compLen
	if off == len(b) {
		return "", errors.New("ClientHello missing extensions/SNI")
	}
	if off+2 > len(b) {
		return "", errors.New("short extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+extTotal != len(b) {
		return "", errors.New("extensions length mismatch")
	}
	end := off + extTotal
	for off+4 <= end {
		typ := binary.BigEndian.Uint16(b[off : off+2])
		elen := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if off+elen > end {
			return "", errors.New("extension exceeds ClientHello")
		}
		if typ == 0 { // server_name
			ext := b[off : off+elen]
			if len(ext) < 2 {
				return "", errors.New("short SNI extension")
			}
			listLen := int(binary.BigEndian.Uint16(ext[:2]))
			if listLen != len(ext)-2 {
				return "", errors.New("SNI list length mismatch")
			}
			p := 2
			for p+3 <= len(ext) {
				nameType := ext[p]
				nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
				p += 3
				if p+nameLen > len(ext) {
					return "", errors.New("SNI name exceeds extension")
				}
				if nameType == 0 {
					if nameLen == 0 {
						return "", errors.New("empty SNI")
					}
					return string(ext[p : p+nameLen]), nil
				}
				p += nameLen
			}
			return "", errors.New("SNI lacks host_name")
		}
		off += elen
	}
	if off != end {
		return "", errors.New("trailing partial extension")
	}
	return "", errors.New("ClientHello lacks SNI")
}
