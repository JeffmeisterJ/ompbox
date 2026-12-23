package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"omp-sandbox/internal/policy"
)

type testResolverCall struct {
	network string
	host    string
}

type fakeNetResolver struct {
	mu    sync.Mutex
	addrs map[string][]netip.Addr
	errs  map[string]error
	calls []testResolverCall
}

func (r *fakeNetResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.calls = append(r.calls, testResolverCall{network: network, host: host})
	addrs := append([]netip.Addr(nil), r.addrs[host]...)
	err := r.errs[host]
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return addrs, nil
}

func (r *fakeNetResolver) Calls() []testResolverCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]testResolverCall(nil), r.calls...)
}

type fakeEchoDialer struct {
	mu    sync.Mutex
	dials []string
}

func (d *fakeEchoDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, address)
	d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	go echoTestPipe(ctx, server)
	return client, nil
}

func echoTestPipe(ctx context.Context, s net.Conn) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-done:
		}
	}()
	defer close(done)
	defer func() { _ = s.Close() }()
	buf := make([]byte, 4096)
	for {
		n, err := s.Read(buf)
		if n > 0 {
			if _, werr := s.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (d *fakeEchoDialer) Dials() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dials...)
}

func testPolicyWithNetwork(t *testing.T, rules ...policy.NetworkRule) policy.Policy {
	t.Helper()
	p := policy.Empty()
	for _, r := range rules {
		nr, err := policy.NormalizeNetworkRule(r)
		if err != nil {
			t.Fatalf("NormalizeNetworkRule(%+v): %v", r, err)
		}
		p.Network = append(p.Network, nr)
	}
	out, err := policy.Normalize(p)
	if err != nil {
		t.Fatalf("Normalize policy: %v", err)
	}
	return out
}

func startTestEgressProxy(t *testing.T, res Resolver, dial Dialer, p policy.Policy) (*Egress, string) {
	t.Helper()
	e := NewEgress(res, dial)
	e.SetPolicy(p, 1)
	dir := t.TempDir()
	proxyPath := filepath.Join(dir, "p.sock")
	dnsPath := filepath.Join(dir, "d.sock")
	if err := e.Start(proxyPath, dnsPath); err != nil {
		t.Fatalf("Egress.Start: %v", err)
	}
	t.Cleanup(func() { _ = e.Stop() })
	return e, proxyPath
}

type testProxyClient struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
}

func newTestProxyClient(t *testing.T, path string) *testProxyClient {
	t.Helper()
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy unix socket: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &testProxyClient{t: t, conn: conn, br: bufio.NewReader(conn)}
}

func (c *testProxyClient) write(b []byte) {
	c.t.Helper()
	_ = c.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.conn.Write(b); err != nil {
		c.t.Fatalf("write proxy request: %v", err)
	}
}

func (c *testProxyClient) writeString(s string) {
	c.write([]byte(s))
}

func (c *testProxyClient) readStatus() int {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := c.br.ReadString('\n')
	if err != nil {
		c.t.Fatalf("read HTTP status line: %v", err)
	}
	for {
		h, err := c.br.ReadString('\n')
		if err != nil {
			c.t.Fatalf("read HTTP response headers: %v", err)
		}
		if h == "\r\n" || h == "\n" {
			break
		}
	}
	fields := strings.Fields(strings.TrimRight(line, "\r\n"))
	if len(fields) < 2 {
		c.t.Fatalf("malformed HTTP status line %q", line)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		c.t.Fatalf("invalid HTTP status code %q: %v", fields[1], err)
	}
	return code
}

func (c *testProxyClient) readExact(n int) []byte {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.br, buf); err != nil {
		c.t.Fatalf("read %d proxy bytes: %v", n, err)
	}
	return buf
}

func (c *testProxyClient) expectClosed() {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.br.ReadByte()
	if err == nil {
		c.t.Fatal("expected proxy connection to close, but read succeeded")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		c.t.Fatal("proxy connection stayed open (read timed out)")
	}
}

func waitForEgressState(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

type testSlowReader struct {
	data  []byte
	off   int
	reads int
}

func (r *testSlowReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = r.data[r.off]
	r.off++
	r.reads++
	return 1, nil
}

func testSNIExtension(host string) []byte {
	name := []byte(host)
	data := make([]byte, 0, 5+len(name))
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(3+len(name)))
	data = append(data, u16[:]...)
	data = append(data, 0x00) // name_type host_name
	binary.BigEndian.PutUint16(u16[:], uint16(len(name)))
	data = append(data, u16[:]...)
	data = append(data, name...)
	ext := make([]byte, 4, 4+len(data))
	binary.BigEndian.PutUint16(ext[0:2], 0x0000) // server_name extension
	binary.BigEndian.PutUint16(ext[2:4], uint16(len(data)))
	ext = append(ext, data...)
	return ext
}

func testClientHelloSNI(host string) []byte {
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version
	body = append(body, bytes.Repeat([]byte{0x42}, 32)...)
	body = append(body, 0x00)                   // session_id length
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher_suites
	body = append(body, 0x01, 0x00)             // compression_methods
	var exts []byte
	exts = append(exts, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04) // supported_versions
	exts = append(exts, testSNIExtension(host)...)
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(exts)))
	body = append(body, extLen[:]...)
	body = append(body, exts...)
	n := len(body)
	hs := make([]byte, 4, 4+n)
	hs[0] = 0x01
	hs[1] = byte(n >> 16)
	hs[2] = byte(n >> 8)
	hs[3] = byte(n)
	hs = append(hs, body...)
	return hs
}

func testTLSRecord(payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

func TestParseClientHelloSNI(t *testing.T) {
	const host = "api.example.com"
	hs := testClientHelloSNI(host)
	got, err := parseClientHelloSNI(hs)
	if err != nil {
		t.Fatalf("parseClientHelloSNI(valid): %v", err)
	}
	if got != host {
		t.Fatalf("parseClientHelloSNI SNI = %q, want %q", got, host)
	}
	if _, err := parseClientHelloSNI(hs[:len(hs)-1]); err == nil {
		t.Fatal("parseClientHelloSNI accepted a truncated ClientHello")
	}
	wrongType := append([]byte(nil), hs...)
	wrongType[0] = 0x02
	if _, err := parseClientHelloSNI(wrongType); err == nil {
		t.Fatal("parseClientHelloSNI accepted a non-ClientHello handshake")
	}
}

func TestSniffTLSSlowReader(t *testing.T) {
	const host = "slow.example.com"
	rec := testTLSRecord(testClientHelloSNI(host))
	slow := &testSlowReader{data: rec}
	br := bufio.NewReaderSize(slow, 4096)
	raw, got, err := sniffTLS(br)
	if err != nil {
		t.Fatalf("sniffTLS over one-byte reads: %v", err)
	}
	if got != host {
		t.Fatalf("sniffTLS host = %q, want %q", got, host)
	}
	if !bytes.Equal(raw, rec) {
		t.Fatalf("sniffTLS raw bytes mismatch: got %d bytes, want %d", len(raw), len(rec))
	}
	if slow.off != len(rec) {
		t.Fatalf("slow reader consumed %d bytes, want %d", slow.off, len(rec))
	}
}

func TestSniffTLSSplitRecords(t *testing.T) {
	const host = "split.example.com"
	hs := testClientHelloSNI(host)
	tail := []byte("application-tail")
	cases := []struct {
		name string
		cut  int
	}{
		{name: "split handshake header", cut: 2},
		{name: "split ClientHello body", cut: len(hs) / 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec1 := testTLSRecord(hs[:tc.cut])
			rec2 := testTLSRecord(hs[tc.cut:])
			wantRaw := append(append([]byte(nil), rec1...), rec2...)
			input := append(append([]byte(nil), wantRaw...), tail...)
			br := bufio.NewReaderSize(bytes.NewReader(input), 4096)
			raw, got, err := sniffTLS(br)
			if err != nil {
				t.Fatalf("sniffTLS split records: %v", err)
			}
			if got != host {
				t.Fatalf("sniffTLS host = %q, want %q", got, host)
			}
			if !bytes.Equal(raw, wantRaw) {
				t.Fatalf("sniffTLS raw does not contain both handshake records verbatim")
			}
			rest, err := io.ReadAll(br)
			if err != nil {
				t.Fatalf("read trailing bytes: %v", err)
			}
			if !bytes.Equal(rest, tail) {
				t.Fatalf("sniffTLS consumed trailing bytes: got %q, want %q", rest, tail)
			}
		})
	}
}

func TestSniffTLSRejectsOversizedAndTruncated(t *testing.T) {
	fullHS := testClientHelloSNI("trunc.example.com")
	cases := []struct {
		name  string
		input []byte
	}{
		{
			name:  "record over TLS cap",
			input: []byte{0x16, 0x03, 0x03, 0x40, 0x01},
		},
		{
			name:  "record exceeds raw inspection cap",
			input: []byte{0x16, 0x03, 0x03, 0x40, 0x00},
		},
		{
			name:  "oversized ClientHello length",
			input: testTLSRecord([]byte{0x01, 0x00, 0x40, 0x00}),
		},
		{
			name:  "truncated ClientHello",
			input: testTLSRecord(fullHS[:len(fullHS)/2]),
		},
		{
			name:  "zero-length record",
			input: []byte{0x16, 0x03, 0x03, 0x00, 0x00},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			br := bufio.NewReaderSize(bytes.NewReader(tc.input), 4096)
			_, host, err := sniffTLS(br)
			if err == nil {
				t.Fatalf("sniffTLS accepted %s", tc.name)
			}
			if host != "" {
				t.Fatalf("sniffTLS returned host %q with error", host)
			}
		})
	}
}

func TestParseAuthorityStrict(t *testing.T) {
	valid := []struct {
		in   string
		host string
		port int
	}{
		{in: "example.com:443", host: "example.com", port: 443},
		{in: "93.184.216.34:80", host: "93.184.216.34", port: 80},
		{in: "Example.COM:8080", host: "Example.COM", port: 8080},
	}
	for _, tc := range valid {
		host, port, ok := parseAuthorityStrict(tc.in)
		if !ok || host != tc.host || port != tc.port {
			t.Errorf("parseAuthorityStrict(%q) = (%q, %d, %v), want (%q, %d, true)", tc.in, host, port, ok, tc.host, tc.port)
		}
	}
	invalid := []string{
		"",
		"example.com",
		":443",
		"example.com:",
		"example.com:65536",
		"example.com:abc",
		"user@example.com:443",
		"example.com:443/path",
		"example.com:443?x",
		"example.com:443#f",
		"example.com :443",
		"[::1]:443",
		"::1:443",
	}
	for _, in := range invalid {
		if host, port, ok := parseAuthorityStrict(in); ok {
			t.Errorf("parseAuthorityStrict(%q) = (%q, %d, true), want rejection", in, host, port)
		}
	}
}

func TestParseAuthorityLoose(t *testing.T) {
	valid := []struct {
		in   string
		host string
		port int
	}{
		{in: "example.com", host: "example.com", port: -1},
		{in: "example.com:80", host: "example.com", port: 80},
		{in: "  Example.COM:8080  ", host: "Example.COM", port: 8080},
		{in: "127.0.0.1", host: "127.0.0.1", port: -1},
		{in: "example.com:0", host: "example.com", port: 0},
	}
	for _, tc := range valid {
		host, port, ok := parseAuthorityLoose(tc.in)
		if !ok || host != tc.host || port != tc.port {
			t.Errorf("parseAuthorityLoose(%q) = (%q, %d, %v), want (%q, %d, true)", tc.in, host, port, ok, tc.host, tc.port)
		}
	}
	invalid := []string{
		"",
		"   ",
		"example.com:",
		"example.com:65536",
		"example.com:abc",
		"user@example.com",
		"example.com/path",
		"example.com?x",
		"example.com#f",
		"[::1]",
		"[::1]:443",
	}
	for _, in := range invalid {
		if host, port, ok := parseAuthorityLoose(in); ok {
			t.Errorf("parseAuthorityLoose(%q) = (%q, %d, true), want rejection", in, host, port)
		}
	}
}

func TestParseHTTPHeader(t *testing.T) {
	valid := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: keep-alive\r\nX-Test: one\r\n\r\n"
	first, headers, err := parseHTTPHeader([]byte(valid))
	if err != nil {
		t.Fatalf("parseHTTPHeader(valid): %v", err)
	}
	if first != "CONNECT example.com:443 HTTP/1.1" {
		t.Fatalf("parseHTTPHeader first line = %q", first)
	}
	if host, ok := headers.Get("host"); !ok || host != "example.com:443" {
		t.Fatalf("headers.Get(host) = (%q, %v)", host, ok)
	}
	if x, ok := headers.Get("X-Test"); !ok || x != "one" {
		t.Fatalf("headers.Get(X-Test) = (%q, %v)", x, ok)
	}
	if _, ok := headers.Get("missing"); ok {
		t.Fatal("headers.Get(missing) unexpectedly present")
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{
			name: "empty request",
			raw:  "",
		},
		{
			name: "obsolete folding",
			raw:  "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX: one\r\n two\r\n\r\n",
		},
		{
			name: "multiple Host headers",
			raw:  "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nHost: other.example\r\n\r\n",
		},
		{
			name: "malformed header line",
			raw:  "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nnot-a-header\r\n\r\n",
		},
		{
			name: "empty header name",
			raw:  "GET http://example.com/ HTTP/1.1\r\n: value\r\n\r\n",
		},
		{
			name: "incomplete header",
			raw:  "GET http://example.com/ HTTP/1.1\r\nHost: example.com",
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if first, headers, err := parseHTTPHeader([]byte(tc.raw)); err == nil {
				t.Fatalf("parseHTTPHeader accepted invalid header: first=%q headers=%v", first, headers)
			}
		})
	}
}

func TestReadHeaderCapped(t *testing.T) {
	header := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\n"
	input := header + "BODY"

	t.Run("valid leaves body buffered", func(t *testing.T) {
		br := bufio.NewReaderSize(strings.NewReader(input), 4096)
		got, err := readHeaderCapped(br, 4096)
		if err != nil {
			t.Fatalf("readHeaderCapped: %v", err)
		}
		if string(got) != header {
			t.Fatalf("readHeaderCapped returned %q, want %q", got, header)
		}
		rest, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("read remaining body: %v", err)
		}
		if string(rest) != "BODY" {
			t.Fatalf("readHeaderCapped consumed body: got %q", rest)
		}
	})

	t.Run("valid with fragmented lines", func(t *testing.T) {
		br := bufio.NewReaderSize(strings.NewReader(input), 16)
		got, err := readHeaderCapped(br, 4096)
		if err != nil {
			t.Fatalf("readHeaderCapped: %v", err)
		}
		if string(got) != header {
			t.Fatalf("readHeaderCapped returned %q, want %q", got, header)
		}
		rest, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("read remaining body: %v", err)
		}
		if string(rest) != "BODY" {
			t.Fatalf("readHeaderCapped consumed body: got %q", rest)
		}
	})

	t.Run("over limit", func(t *testing.T) {
		br := bufio.NewReaderSize(strings.NewReader(input), 4096)
		if _, err := readHeaderCapped(br, 20); err == nil {
			t.Fatal("readHeaderCapped accepted header over limit")
		}
	})

	t.Run("unterminated", func(t *testing.T) {
		br := bufio.NewReaderSize(strings.NewReader("GET / HTTP/1.1\r\nHost: example.com\r\n"), 4096)
		if _, err := readHeaderCapped(br, 4096); err == nil {
			t.Fatal("readHeaderCapped accepted unterminated header")
		}
	})
}

func TestResolveAndDialHostRule(t *testing.T) {
	const host = "example.com"
	const publicIP = "93.184.216.34"
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {netip.MustParseAddr(publicIP)},
	}}
	dial := &fakeEchoDialer{}
	p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{443}})
	e := NewEgress(res, dial)
	e.SetPolicy(p, 1)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	up, f, code, err := e.resolveAndDial(ctx, serverConn, host, netip.Addr{}, 443)
	if err != nil {
		t.Fatalf("resolveAndDial allowed host: %v", err)
	}
	if code != 200 || up == nil || f == nil {
		t.Fatalf("resolveAndDial = (code=%d, up=%v, flow=%v)", code, up, f)
	}
	defer e.unregisterFlow(f)
	defer up.Close()

	calls := res.Calls()
	if len(calls) != 1 || calls[0].network != "ip" || calls[0].host != host {
		t.Fatalf("resolver calls = %+v, want one ip lookup for %q", calls, host)
	}
	dials := dial.Dials()
	if len(dials) != 1 || dials[0] != publicIP+":443" {
		t.Fatalf("dialed %v, want [%s:443]", dials, publicIP)
	}
	if got := e.ActiveFlows(); got != 1 {
		t.Fatalf("ActiveFlows = %d, want 1", got)
	}
	if got := e.RuleFlowCount(p.Network[0].ID); got != 1 {
		t.Fatalf("RuleFlowCount = %d, want 1", got)
	}
	if got := e.RuleFlowCount("net-does-not-exist"); got != 0 {
		t.Fatalf("RuleFlowCount(unknown) = %d, want 0", got)
	}
}

func TestResolveAndDialRejectsDisallowed(t *testing.T) {
	const host = "example.com"

	t.Run("host rule port mismatch", func(t *testing.T) {
		res := &fakeNetResolver{addrs: map[string][]netip.Addr{
			host: {netip.MustParseAddr("93.184.216.34")},
		}}
		dial := &fakeEchoDialer{}
		p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{443}})
		e := NewEgress(res, dial)
		e.SetPolicy(p, 1)
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		up, f, code, err := e.resolveAndDial(ctx, serverConn, host, netip.Addr{}, 444)
		if f != nil {
			e.unregisterFlow(f)
		}
		if up != nil {
			_ = up.Close()
		}
		if err == nil || code != 403 || up != nil || f != nil {
			t.Fatalf("resolveAndDial disallowed port = (code=%d, up=%v, flow=%v, err=%v), want denial", code, up, f, err)
		}
		if dials := dial.Dials(); len(dials) != 0 {
			t.Fatalf("disallowed port target was dialed: %v", dials)
		}
		if calls := res.Calls(); len(calls) != 0 {
			t.Fatalf("resolver calls = %d, want 0", len(calls))
		}
	})

	t.Run("no IPv4 candidates", func(t *testing.T) {
		res := &fakeNetResolver{addrs: map[string][]netip.Addr{
			host: {
				netip.MustParseAddr("::1"),
				netip.MustParseAddr("fc00::1"),
			},
		}}
		dial := &fakeEchoDialer{}
		p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{443}})
		e := NewEgress(res, dial)
		e.SetPolicy(p, 1)
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		up, f, code, err := e.resolveAndDial(ctx, serverConn, host, netip.Addr{}, 443)
		if f != nil {
			e.unregisterFlow(f)
		}
		if up != nil {
			_ = up.Close()
		}
		if err == nil || code != 403 || up != nil || f != nil {
			t.Fatalf("resolveAndDial no candidates = (code=%d, up=%v, flow=%v, err=%v), want denial", code, up, f, err)
		}
		if dials := dial.Dials(); len(dials) != 0 {
			t.Fatalf("no-candidate target was dialed: %v", dials)
		}
	})
}

func TestResolveAndDialPrivateWithCIDR(t *testing.T) {
	const host = "example.com"
	const privateIP = "10.0.0.1"
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {netip.MustParseAddr(privateIP)},
	}}
	dial := &fakeEchoDialer{}
	p := testPolicyWithNetwork(t,
		policy.NetworkRule{Host: host, Ports: []int{443}},
		policy.NetworkRule{CIDR: "10.0.0.0/8", Ports: []int{443}},
	)
	var hostRuleID, cidrRuleID string
	for _, r := range p.Network {
		if r.Host != "" {
			hostRuleID = r.ID
		} else {
			cidrRuleID = r.ID
		}
	}
	if hostRuleID == "" || cidrRuleID == "" {
		t.Fatalf("missing rule IDs in normalized policy: %+v", p.Network)
	}
	e := NewEgress(res, dial)
	e.SetPolicy(p, 1)
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	up, f, code, err := e.resolveAndDial(ctx, serverConn, host, netip.Addr{}, 443)
	if err != nil {
		t.Fatalf("resolveAndDial with CIDR override: %v", err)
	}
	if code != 200 || up == nil || f == nil {
		t.Fatalf("resolveAndDial = (code=%d, up=%v, flow=%v)", code, up, f)
	}
	defer e.unregisterFlow(f)
	defer up.Close()
	dials := dial.Dials()
	if len(dials) != 1 || dials[0] != privateIP+":443" {
		t.Fatalf("dialed %v, want [%s:443]", dials, privateIP)
	}
	if got := e.RuleFlowCount(hostRuleID); got != 1 {
		t.Fatalf("host RuleFlowCount = %d, want 1", got)
	}
	if got := e.RuleFlowCount(cidrRuleID); got != 1 {
		t.Fatalf("CIDR RuleFlowCount = %d, want 1", got)
	}
}

func TestResolveAndDialHostRuleAllowsPrivateAndSkipsIPv6(t *testing.T) {
	const host = "example.com"
	const privateIP = "10.0.0.5"
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {
			netip.MustParseAddr("::1"),
			netip.MustParseAddr("fc00::1"),
			netip.MustParseAddr(privateIP),
			netip.MustParseAddr("127.0.0.1"),
		},
	}}
	dial := &fakeEchoDialer{}
	p := testPolicyWithNetwork(t,
		policy.NetworkRule{Host: host, Ports: []int{443}},
		policy.NetworkRule{Action: policy.NetworkDeny, CIDR: "10.0.0.0/8", Ports: []int{443}},
	)
	e := NewEgress(res, dial)
	e.SetPolicy(p, 1)
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	up, f, code, err := e.resolveAndDial(ctx, serverConn, host, netip.Addr{}, 443)
	if err != nil {
		t.Fatalf("resolveAndDial host override: %v", err)
	}
	if code != 200 || up == nil || f == nil {
		t.Fatalf("resolveAndDial = (code=%d, up=%v, flow=%v)", code, up, f)
	}
	defer e.unregisterFlow(f)
	defer up.Close()
	dials := dial.Dials()
	if len(dials) != 1 || dials[0] != privateIP+":443" {
		t.Fatalf("dialed %v, want first IPv4 [%s:443] (host allow overrides network deny)", dials, privateIP)
	}
}

func TestEgressProxyCONNECTDeniedEmptyPolicy(t *testing.T) {
	res := &fakeNetResolver{}
	dial := &fakeEchoDialer{}
	_, proxyPath := startTestEgressProxy(t, res, dial, policy.Empty())
	c := newTestProxyClient(t, proxyPath)
	c.writeString("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	if code := c.readStatus(); code != 403 {
		t.Fatalf("CONNECT status = %d, want 403", code)
	}
	if dials := dial.Dials(); len(dials) != 0 {
		t.Fatalf("denied CONNECT dialed %v", dials)
	}
	if calls := res.Calls(); len(calls) != 0 {
		t.Fatalf("denied CONNECT resolved %v", calls)
	}
}

func TestEgressProxyCONNECTIPInspectRejectsMalformed(t *testing.T) {
	res := &fakeNetResolver{}
	dial := &fakeEchoDialer{}
	_, proxyPath := startTestEgressProxy(t, res, dial, policy.Empty())
	cases := []struct {
		name    string
		payload []byte
	}{
		{name: "non HTTP or TLS bytes", payload: []byte("this is not tls or http\r\n\r\n")},
		{name: "malformed TLS record", payload: []byte{0x16, 0x03, 0x03, 0x00, 0x00}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestProxyClient(t, proxyPath)
			c.writeString("CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n")
			if code := c.readStatus(); code != 200 {
				t.Fatalf("CONNECT status = %d, want 200 before inspection", code)
			}
			c.write(tc.payload)
			c.expectClosed()
		})
	}
	if dials := dial.Dials(); len(dials) != 0 {
		t.Fatalf("malformed inspected payload dialed %v", dials)
	}
	if calls := res.Calls(); len(calls) != 0 {
		t.Fatalf("malformed inspected payload resolved %v", calls)
	}
}

func TestEgressProxyCONNECTIPInspectTLSAllowed(t *testing.T) {
	const host = "example.com"
	const resolvedIP = "93.184.216.34"
	const originalTarget = "1.1.1.1:443"
	p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{443}})
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {netip.MustParseAddr(resolvedIP)},
	}}
	dial := &fakeEchoDialer{}
	e, proxyPath := startTestEgressProxy(t, res, dial, p)
	c := newTestProxyClient(t, proxyPath)
	c.writeString("CONNECT " + originalTarget + " HTTP/1.1\r\nHost: " + originalTarget + "\r\n\r\n")
	if code := c.readStatus(); code != 200 {
		t.Fatalf("CONNECT status = %d, want 200", code)
	}
	record := testTLSRecord(testClientHelloSNI(host))
	payload := []byte("after-client-hello")
	sent := append(append([]byte(nil), record...), payload...)
	c.write(sent)
	if got := c.readExact(len(sent)); !bytes.Equal(got, sent) {
		t.Fatalf("echoed tunnel bytes mismatch: got %d bytes, want %d", len(got), len(sent))
	}
	calls := res.Calls()
	if len(calls) != 1 || calls[0].network != "ip" || calls[0].host != host {
		t.Fatalf("resolver calls = %+v, want one ip lookup for %q", calls, host)
	}
	dials := dial.Dials()
	if len(dials) != 1 || dials[0] != resolvedIP+":443" {
		t.Fatalf("dialed %v, want resolved [%s:443] (not original %s)", dials, resolvedIP, originalTarget)
	}
	waitForEgressState(t, "active inspected flow", func() bool {
		return e.ActiveFlows() == 1 && e.RuleFlowCount(p.Network[0].ID) == 1
	})
}

func TestEgressProxyCONNECTHostAllowed(t *testing.T) {
	const host = "example.com"
	const publicIP = "93.184.216.34"
	p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{443}})
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {netip.MustParseAddr(publicIP)},
	}}
	dial := &fakeEchoDialer{}
	e, proxyPath := startTestEgressProxy(t, res, dial, p)
	c := newTestProxyClient(t, proxyPath)
	c.writeString("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n")
	if code := c.readStatus(); code != 200 {
		t.Fatalf("CONNECT status = %d, want 200", code)
	}
	payload := []byte("connect-host-payload")
	c.write(payload)
	if got := c.readExact(len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("echoed CONNECT payload = %q, want %q", got, payload)
	}
	dials := dial.Dials()
	if len(dials) != 1 || dials[0] != publicIP+":443" {
		t.Fatalf("dialed %v, want [%s:443]", dials, publicIP)
	}
	waitForEgressState(t, "active CONNECT flow", func() bool {
		return e.ActiveFlows() == 1 && e.RuleFlowCount(p.Network[0].ID) == 1
	})
}

func TestEgressProxyAbsoluteHTTPHostMismatch(t *testing.T) {
	const host = "example.com"
	p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{80}})
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {netip.MustParseAddr("93.184.216.34")},
	}}
	dial := &fakeEchoDialer{}
	_, proxyPath := startTestEgressProxy(t, res, dial, p)
	hostHeaders := []string{"other.example", host + ":8080"}
	for _, hostHeader := range hostHeaders {
		c := newTestProxyClient(t, proxyPath)
		c.writeString("GET http://" + host + "/ HTTP/1.1\r\nHost: " + hostHeader + "\r\n\r\n")
		if code := c.readStatus(); code != 400 {
			t.Fatalf("inconsistent Host %q status = %d, want 400", hostHeader, code)
		}
	}
	if dials := dial.Dials(); len(dials) != 0 {
		t.Fatalf("mismatched absolute-form request dialed %v", dials)
	}
	if calls := res.Calls(); len(calls) != 0 {
		t.Fatalf("mismatched absolute-form request resolved %v", calls)
	}
}

func TestEgressProxyAbsoluteHTTPAllowed(t *testing.T) {
	const host = "example.com"
	const publicIP = "93.184.216.34"
	p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{8080}})
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {netip.MustParseAddr(publicIP)},
	}}
	dial := &fakeEchoDialer{}
	e, proxyPath := startTestEgressProxy(t, res, dial, p)
	c := newTestProxyClient(t, proxyPath)
	raw := []byte("GET http://" + host + ":8080/path?q=1 HTTP/1.1\r\nHost: " + host + ":8080\r\nX-Test: 1\r\n\r\nhello-body")
	c.write(raw)
	if got := c.readExact(len(raw)); !bytes.Equal(got, raw) {
		t.Fatalf("echoed absolute-form request mismatch:\ngot  %q\nwant %q", got, raw)
	}
	calls := res.Calls()
	if len(calls) != 1 || calls[0].network != "ip" || calls[0].host != host {
		t.Fatalf("resolver calls = %+v, want one ip lookup for %q", calls, host)
	}
	dials := dial.Dials()
	if len(dials) != 1 || dials[0] != publicIP+":8080" {
		t.Fatalf("dialed %v, want [%s:8080]", dials, publicIP)
	}
	waitForEgressState(t, "active absolute-form flow", func() bool {
		return e.ActiveFlows() == 1 && e.RuleFlowCount(p.Network[0].ID) == 1
	})
}

func TestEgressFlowClosureOnRevocation(t *testing.T) {
	const host = "example.com"
	const publicIP = "93.184.216.34"
	p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{443}})
	ruleID := p.Network[0].ID
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {netip.MustParseAddr(publicIP)},
	}}
	dial := &fakeEchoDialer{}
	e, proxyPath := startTestEgressProxy(t, res, dial, p)
	c := newTestProxyClient(t, proxyPath)
	c.writeString("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n")
	if code := c.readStatus(); code != 200 {
		t.Fatalf("CONNECT status = %d, want 200", code)
	}
	waitForEgressState(t, "active flow", func() bool {
		return e.ActiveFlows() == 1 && e.RuleFlowCount(ruleID) == 1
	})
	before := []byte("before-revoke")
	c.write(before)
	if got := c.readExact(len(before)); !bytes.Equal(got, before) {
		t.Fatalf("pre-revoke echo = %q, want %q", got, before)
	}

	e.SetPolicy(policy.Empty(), 2)
	if got := e.ActiveFlows(); got != 0 {
		t.Fatalf("ActiveFlows after revocation = %d, want 0", got)
	}
	if got := e.RuleFlowCount(ruleID); got != 0 {
		t.Fatalf("RuleFlowCount(removed) = %d, want 0", got)
	}
	c.expectClosed()

	next := newTestProxyClient(t, proxyPath)
	next.writeString("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n")
	if code := next.readStatus(); code != 403 {
		t.Fatalf("new CONNECT after revocation status = %d, want 403", code)
	}
	if dials := dial.Dials(); len(dials) != 1 {
		t.Fatalf("dial count after revocation = %d, want 1", len(dials))
	}
}

func TestEgressFlowRetainedWithOverlappingRule(t *testing.T) {
	const host = "example.com"
	const publicIP = "93.184.216.34"
	p := testPolicyWithNetwork(t,
		policy.NetworkRule{Host: host, Ports: []int{80, 443}},
		policy.NetworkRule{Host: host, Ports: []int{443}},
	)
	var wideID, narrowID string
	for _, r := range p.Network {
		switch len(r.Ports) {
		case 1:
			narrowID = r.ID
		case 2:
			wideID = r.ID
		default:
			t.Fatalf("unexpected rule ports in %+v", r)
		}
	}
	if wideID == "" || narrowID == "" {
		t.Fatalf("missing overlapping rule IDs: %+v", p.Network)
	}
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {netip.MustParseAddr(publicIP)},
	}}
	dial := &fakeEchoDialer{}
	e, proxyPath := startTestEgressProxy(t, res, dial, p)
	c := newTestProxyClient(t, proxyPath)
	c.writeString("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n")
	if code := c.readStatus(); code != 200 {
		t.Fatalf("CONNECT status = %d, want 200", code)
	}
	waitForEgressState(t, "flow allowed by both rules", func() bool {
		return e.ActiveFlows() == 1 &&
			e.RuleFlowCount(wideID) == 1 &&
			e.RuleFlowCount(narrowID) == 1
	})

	afterWide, changed, err := policy.RemoveNetworkRule(&p, wideID)
	if err != nil || !changed {
		t.Fatalf("RemoveNetworkRule(wide) = (%v, changed=%v)", err, changed)
	}
	e.SetPolicy(afterWide, afterWide.Generation)
	if got := e.ActiveFlows(); got != 1 {
		t.Fatalf("ActiveFlows after removing overlapping rule = %d, want 1", got)
	}
	if got := e.RuleFlowCount(wideID); got != 0 {
		t.Fatalf("RuleFlowCount(removed wide) = %d, want 0", got)
	}
	if got := e.RuleFlowCount(narrowID); got != 1 {
		t.Fatalf("RuleFlowCount(remaining narrow) = %d, want 1", got)
	}
	alive := []byte("still-alive")
	c.write(alive)
	if got := c.readExact(len(alive)); !bytes.Equal(got, alive) {
		t.Fatalf("echo after overlapping rule removal = %q, want %q", got, alive)
	}

	afterNarrow, changed, err := policy.RemoveNetworkRule(&afterWide, narrowID)
	if err != nil || !changed {
		t.Fatalf("RemoveNetworkRule(narrow) = (%v, changed=%v)", err, changed)
	}
	e.SetPolicy(afterNarrow, afterNarrow.Generation)
	if got := e.ActiveFlows(); got != 0 {
		t.Fatalf("ActiveFlows after removing final rule = %d, want 0", got)
	}
	c.expectClosed()
	if got := len(dial.Dials()); got != 1 {
		t.Fatalf("dial count = %d, want 1", got)
	}
}

func TestEgressProxyAbsoluteHTTPNetworkPrecedence(t *testing.T) {
	t.Run("network deny beats allow all", func(t *testing.T) {
		p := testPolicyWithNetwork(t,
			policy.NetworkRule{Action: policy.NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{80}},
			policy.NetworkRule{Action: policy.NetworkDeny, CIDR: "172.16.0.0/16", Ports: []int{80}},
		)
		res := &fakeNetResolver{}
		dial := &fakeEchoDialer{}
		_, proxyPath := startTestEgressProxy(t, res, dial, p)

		allowed := newTestProxyClient(t, proxyPath)
		raw := []byte("GET http://8.8.8.8/ HTTP/1.1\r\nHost: 8.8.8.8\r\n\r\nallowed")
		allowed.write(raw)
		if got := allowed.readExact(len(raw)); !bytes.Equal(got, raw) {
			t.Fatalf("allowed IP echo mismatch: got %q, want %q", got, raw)
		}
		if dials := dial.Dials(); len(dials) != 1 || dials[0] != "8.8.8.8:80" {
			t.Fatalf("dials after allowed IP = %v, want [8.8.8.8:80]", dials)
		}

		denied := newTestProxyClient(t, proxyPath)
		denied.writeString("GET http://172.16.44.107/ HTTP/1.1\r\nHost: 172.16.44.107\r\n\r\n")
		if code := denied.readStatus(); code != 403 {
			t.Fatalf("denied IP status = %d, want 403", code)
		}
		if dials := dial.Dials(); len(dials) != 1 {
			t.Fatalf("denied IP was dialed: %v", dials)
		}
	})

	t.Run("exact host allow beats network deny", func(t *testing.T) {
		p := testPolicyWithNetwork(t,
			policy.NetworkRule{Action: policy.NetworkDeny, CIDR: "172.16.0.0/16", Ports: []int{80}},
			policy.NetworkRule{Action: policy.NetworkAllow, Host: "172.16.44.107", Ports: []int{80}},
		)
		res := &fakeNetResolver{}
		dial := &fakeEchoDialer{}
		_, proxyPath := startTestEgressProxy(t, res, dial, p)

		allowed := newTestProxyClient(t, proxyPath)
		raw := []byte("GET http://172.16.44.107/ HTTP/1.1\r\nHost: 172.16.44.107\r\n\r\nok")
		allowed.write(raw)
		if got := allowed.readExact(len(raw)); !bytes.Equal(got, raw) {
			t.Fatalf("host override echo mismatch: got %q, want %q", got, raw)
		}
		if dials := dial.Dials(); len(dials) != 1 || dials[0] != "172.16.44.107:80" {
			t.Fatalf("dials after host override = %v, want [172.16.44.107:80]", dials)
		}

		denied := newTestProxyClient(t, proxyPath)
		denied.writeString("GET http://172.16.44.108/ HTTP/1.1\r\nHost: 172.16.44.108\r\n\r\n")
		if code := denied.readStatus(); code != 403 {
			t.Fatalf("other denied host status = %d, want 403", code)
		}
		if dials := dial.Dials(); len(dials) != 1 {
			t.Fatalf("other host was dialed: %v", dials)
		}
	})
}

func TestEgressProxyHostnamePrecedenceAndNetworkAllow(t *testing.T) {
	const blockedHost = "blocked.example.com"
	t.Run("hostname deny beats allow all", func(t *testing.T) {
		p := testPolicyWithNetwork(t,
			policy.NetworkRule{Action: policy.NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{443}},
			policy.NetworkRule{Action: policy.NetworkDeny, Host: blockedHost, Ports: []int{443}},
		)
		res := &fakeNetResolver{addrs: map[string][]netip.Addr{
			blockedHost: {netip.MustParseAddr("93.184.216.34")},
		}}
		dial := &fakeEchoDialer{}
		_, proxyPath := startTestEgressProxy(t, res, dial, p)
		c := newTestProxyClient(t, proxyPath)
		c.writeString("CONNECT " + blockedHost + ":443 HTTP/1.1\r\nHost: " + blockedHost + ":443\r\n\r\n")
		if code := c.readStatus(); code != 403 {
			t.Fatalf("denied hostname status = %d, want 403", code)
		}
		if calls := res.Calls(); len(calls) != 0 {
			t.Fatalf("denied hostname resolved %v", calls)
		}
		if dials := dial.Dials(); len(dials) != 0 {
			t.Fatalf("denied hostname dialed %v", dials)
		}
	})

	t.Run("hostname allow beats network deny", func(t *testing.T) {
		const host = "allowed.example.com"
		const resolvedIP = "93.184.216.34"
		p := testPolicyWithNetwork(t,
			policy.NetworkRule{Action: policy.NetworkDeny, CIDR: "93.184.216.0/24", Ports: []int{443}},
			policy.NetworkRule{Action: policy.NetworkAllow, Host: host, Ports: []int{443}},
		)
		res := &fakeNetResolver{addrs: map[string][]netip.Addr{
			host: {netip.MustParseAddr(resolvedIP)},
		}}
		dial := &fakeEchoDialer{}
		_, proxyPath := startTestEgressProxy(t, res, dial, p)
		c := newTestProxyClient(t, proxyPath)
		c.writeString("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n")
		if code := c.readStatus(); code != 200 {
			t.Fatalf("host override status = %d, want 200", code)
		}
		payload := []byte("host-override")
		c.write(payload)
		if got := c.readExact(len(payload)); !bytes.Equal(got, payload) {
			t.Fatalf("echo = %q, want %q", got, payload)
		}
		if dials := dial.Dials(); len(dials) != 1 || dials[0] != resolvedIP+":443" {
			t.Fatalf("dials = %v, want [%s:443]", dials, resolvedIP)
		}
	})

	t.Run("allow all network permits hostname", func(t *testing.T) {
		const host = "example.com"
		const resolvedIP = "93.184.216.34"
		p := testPolicyWithNetwork(t,
			policy.NetworkRule{Action: policy.NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{443}},
		)
		res := &fakeNetResolver{addrs: map[string][]netip.Addr{
			host: {netip.MustParseAddr(resolvedIP)},
		}}
		dial := &fakeEchoDialer{}
		_, proxyPath := startTestEgressProxy(t, res, dial, p)
		c := newTestProxyClient(t, proxyPath)
		c.writeString("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n")
		if code := c.readStatus(); code != 200 {
			t.Fatalf("network allow hostname status = %d, want 200", code)
		}
		if dials := dial.Dials(); len(dials) != 1 || dials[0] != resolvedIP+":443" {
			t.Fatalf("dials = %v, want [%s:443]", dials, resolvedIP)
		}
	})
}
