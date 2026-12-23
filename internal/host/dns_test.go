package host

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"omp-sandbox/internal/policy"
)

type testDNSAnswer struct {
	name        string
	namePointer uint16
	rtype       uint16
	rclass      uint16
	ttl         uint32
	rdata       []byte
	ip          netip.Addr
}

type testDNSReply struct {
	id      uint16
	flags   uint16
	qd      int
	an      int
	ns      int
	ar      int
	qname   string
	qtype   uint16
	qclass  uint16
	answers []testDNSAnswer
}

func (r testDNSReply) qr() bool   { return r.flags&0x8000 != 0 }
func (r testDNSReply) rd() bool   { return r.flags&0x0100 != 0 }
func (r testDNSReply) rcode() int { return int(r.flags & 0x0f) }

func testDNSHeader(id, flags, qd, an, ns, ar uint16) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], qd)
	binary.BigEndian.PutUint16(out[6:8], an)
	binary.BigEndian.PutUint16(out[8:10], ns)
	binary.BigEndian.PutUint16(out[10:12], ar)
	return out
}

func testBuildDNSQuery(id, flags uint16, qname string, qtype, qclass uint16) []byte {
	msg := testDNSHeader(id, flags, 1, 0, 0, 0)
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		if label == "" {
			continue
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], qclass)
	msg = append(msg, tail[:]...)
	return msg
}

func decodeTestDNSName(msg []byte, off int) (name string, next int, ptr uint16, err error) {
	if off < 0 || off >= len(msg) {
		return "", 0, 0, errors.New("DNS name offset out of range")
	}
	if msg[off]&0xc0 == 0xc0 {
		if off+2 > len(msg) {
			return "", 0, 0, errors.New("truncated DNS name pointer")
		}
		ptr = binary.BigEndian.Uint16(msg[off : off+2])
		target := int(ptr & 0x3fff)
		if target >= off {
			return "", 0, 0, errors.New("DNS name pointer does not point backward")
		}
		name, _, _, err = decodeTestDNSName(msg, target)
		if err != nil {
			return "", 0, 0, err
		}
		return name, off + 2, ptr, nil
	}
	var labels []string
	for {
		if off >= len(msg) {
			return "", 0, 0, errors.New("truncated DNS name")
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 {
			return "", 0, 0, errors.New("invalid DNS label length")
		}
		if off+l > len(msg) {
			return "", 0, 0, errors.New("DNS label exceeds message")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	return strings.Join(labels, "."), off, 0, nil
}

func parseTestDNSResponse(t *testing.T, msg []byte) testDNSReply {
	t.Helper()
	if len(msg) < 12 {
		t.Fatalf("DNS response too short: %d bytes", len(msg))
	}
	var r testDNSReply
	r.id = binary.BigEndian.Uint16(msg[0:2])
	r.flags = binary.BigEndian.Uint16(msg[2:4])
	r.qd = int(binary.BigEndian.Uint16(msg[4:6]))
	r.an = int(binary.BigEndian.Uint16(msg[6:8]))
	r.ns = int(binary.BigEndian.Uint16(msg[8:10]))
	r.ar = int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	for range r.qd {
		name, next, _, err := decodeTestDNSName(msg, off)
		if err != nil {
			t.Fatalf("decode question name: %v", err)
		}
		off = next
		if off+4 > len(msg) {
			t.Fatalf("truncated DNS question in response")
		}
		r.qname = name
		r.qtype = binary.BigEndian.Uint16(msg[off : off+2])
		r.qclass = binary.BigEndian.Uint16(msg[off+2 : off+4])
		off += 4
	}
	for range r.an {
		name, next, ptr, err := decodeTestDNSName(msg, off)
		if err != nil {
			t.Fatalf("decode answer name: %v", err)
		}
		off = next
		if off+10 > len(msg) {
			t.Fatalf("truncated DNS answer header")
		}
		var a testDNSAnswer
		a.name = name
		a.namePointer = ptr
		a.rtype = binary.BigEndian.Uint16(msg[off : off+2])
		a.rclass = binary.BigEndian.Uint16(msg[off+2 : off+4])
		a.ttl = binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			t.Fatalf("DNS answer rdata length %d exceeds message", rdlen)
		}
		a.rdata = append([]byte(nil), msg[off:off+rdlen]...)
		if a.rtype == 1 {
			if len(a.rdata) != 4 {
				t.Fatalf("A answer rdata length = %d, want 4", len(a.rdata))
			}
			a.ip = netip.AddrFrom4([4]byte{a.rdata[0], a.rdata[1], a.rdata[2], a.rdata[3]})
		}
		off += rdlen
		r.answers = append(r.answers, a)
	}
	if off != len(msg) {
		t.Fatalf("DNS response has %d trailing bytes", len(msg)-off)
	}
	return r
}

func TestAnswerDNSARecordAndFlags(t *testing.T) {
	const host = "example.com"
	wantIP := netip.MustParseAddr("93.184.216.34")
	p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{443}})
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {wantIP},
	}}
	e := NewEgress(res, &fakeEchoDialer{})
	e.SetPolicy(p, 1)
	cases := []struct {
		name   string
		id     uint16
		flags  uint16
		wantRD bool
	}{
		{name: "RD set", id: 0x1234, flags: 0x0100, wantRD: true},
		{name: "RD clear", id: 0xabcd, flags: 0x0000, wantRD: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := testBuildDNSQuery(tc.id, tc.flags, host, 1, 1)
			resp := e.answerDNS(q)
			if resp == nil {
				t.Fatal("answerDNS returned nil for allowed A query")
			}
			r := parseTestDNSResponse(t, resp)
			if r.id != tc.id {
				t.Fatalf("response ID = 0x%04x, want 0x%04x", r.id, tc.id)
			}
			if !r.qr() {
				t.Fatal("response QR bit is not set")
			}
			if r.rd() != tc.wantRD {
				t.Fatalf("response RD = %v, want %v", r.rd(), tc.wantRD)
			}
			if r.rcode() != 0 {
				t.Fatalf("response rcode = %d, want NOERROR", r.rcode())
			}
			if r.qd != 1 || r.an != 1 || r.ns != 0 || r.ar != 0 {
				t.Fatalf("response counts = qd:%d an:%d ns:%d ar:%d, want 1/1/0/0", r.qd, r.an, r.ns, r.ar)
			}
			if r.qname != host || r.qtype != 1 || r.qclass != 1 {
				t.Fatalf("response question = %q/%d/%d", r.qname, r.qtype, r.qclass)
			}
			if len(r.answers) != 1 {
				t.Fatalf("response answers = %d, want 1", len(r.answers))
			}
			a := r.answers[0]
			if a.name != host {
				t.Fatalf("answer name = %q, want %q", a.name, host)
			}
			if a.namePointer == 0 {
				t.Fatal("answer name is not a compressed qname pointer")
			}
			if a.rtype != 1 || a.rclass != 1 {
				t.Fatalf("answer type/class = %d/%d, want 1/1", a.rtype, a.rclass)
			}
			if a.ttl > 60 {
				t.Fatalf("answer TTL = %d, want <= 60", a.ttl)
			}
			if a.ip != wantIP {
				t.Fatalf("answer address = %s, want %s", a.ip, wantIP)
			}
		})
	}
	calls := res.Calls()
	if len(calls) != len(cases) {
		t.Fatalf("resolver calls = %d, want %d", len(calls), len(cases))
	}
	for _, c := range calls {
		if c.network != "ip4" || c.host != host {
			t.Fatalf("resolver call = (%q, %q), want (ip4, %q)", c.network, c.host, host)
		}
	}
}

func TestAnswerDNSPrivateAllowedByHostOverNetworkDeny(t *testing.T) {
	const host = "example.com"
	p := testPolicyWithNetwork(t,
		policy.NetworkRule{Host: host, Ports: []int{443}},
		policy.NetworkRule{Action: policy.NetworkDeny, CIDR: "10.0.0.0/8", Ports: []int{443}},
	)
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {
			netip.MustParseAddr("10.0.0.5"),
			netip.MustParseAddr("192.168.1.20"),
			netip.MustParseAddr("127.0.0.1"),
		},
	}}
	e := NewEgress(res, &fakeEchoDialer{})
	e.SetPolicy(p, 1)
	resp := e.answerDNS(testBuildDNSQuery(0x1101, 0x0100, host, 1, 1))
	if resp == nil {
		t.Fatal("answerDNS returned nil")
	}
	r := parseTestDNSResponse(t, resp)
	if r.rcode() != 0 || r.qd != 1 || r.an != 3 || len(r.answers) != 3 {
		t.Fatalf("host allow did not retain private A answers over network deny: rcode=%d an=%d answers=%v", r.rcode(), r.an, r.answers)
	}
	for i, want := range []netip.Addr{
		netip.MustParseAddr("10.0.0.5"),
		netip.MustParseAddr("192.168.1.20"),
		netip.MustParseAddr("127.0.0.1"),
	} {
		if got := r.answers[i].ip; got != want {
			t.Fatalf("answer[%d] = %s, want %s", i, got, want)
		}
	}
	if calls := res.Calls(); len(calls) != 1 {
		t.Fatalf("resolver calls = %d, want 1", len(calls))
	}
}

func TestAnswerDNSPrecendenceAndNetworkAllow(t *testing.T) {
	const host = "example.com"
	t.Run("host deny wins over network allow", func(t *testing.T) {
		p := testPolicyWithNetwork(t,
			policy.NetworkRule{Action: policy.NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{443}},
			policy.NetworkRule{Action: policy.NetworkDeny, Host: host, Ports: []int{443}},
		)
		e := NewEgress(&fakeNetResolver{}, &fakeEchoDialer{})
		e.SetPolicy(p, 1)
		resp := e.answerDNS(testBuildDNSQuery(0x1201, 0x0100, host, 1, 1))
		r := parseTestDNSResponse(t, resp)
		if r.rcode() != 5 {
			t.Fatalf("host deny rcode = %d, want REFUSED when no host allow exists", r.rcode())
		}
	})
	t.Run("network allow permits DNS and returns covered addresses", func(t *testing.T) {
		p := testPolicyWithNetwork(t,
			policy.NetworkRule{Action: policy.NetworkAllow, CIDR: "10.0.0.0/8", Ports: []int{443}},
		)
		res := &fakeNetResolver{addrs: map[string][]netip.Addr{
			host: {
				netip.MustParseAddr("10.0.0.5"),
				netip.MustParseAddr("93.184.216.34"),
			},
		}}
		e := NewEgress(res, &fakeEchoDialer{})
		e.SetPolicy(p, 1)
		resp := e.answerDNS(testBuildDNSQuery(0x1202, 0x0100, host, 1, 1))
		r := parseTestDNSResponse(t, resp)
		if r.rcode() != 0 || len(r.answers) != 1 || r.answers[0].ip != netip.MustParseAddr("10.0.0.5") {
			t.Fatalf("network allow DNS answer = rcode=%d answers=%v, want only 10.0.0.5", r.rcode(), r.answers)
		}
	})
}

func TestAnswerDNSAAAANoAnswers(t *testing.T) {
	const host = "example.com"
	p := testPolicyWithNetwork(t, policy.NetworkRule{Host: host, Ports: []int{443}})
	res := &fakeNetResolver{addrs: map[string][]netip.Addr{
		host: {netip.MustParseAddr("93.184.216.34")},
	}}
	e := NewEgress(res, &fakeEchoDialer{})
	e.SetPolicy(p, 1)
	resp := e.answerDNS(testBuildDNSQuery(0x2201, 0x0100, host, 28, 1))
	if resp == nil {
		t.Fatal("answerDNS returned nil for allowed AAAA query")
	}
	r := parseTestDNSResponse(t, resp)
	if !r.qr() || !r.rd() {
		t.Fatalf("AAAA response flags = 0x%04x, want QR and RD", r.flags)
	}
	if r.rcode() != 0 {
		t.Fatalf("AAAA response rcode = %d, want NOERROR", r.rcode())
	}
	if r.qd != 1 || r.an != 0 || r.ns != 0 || r.ar != 0 {
		t.Fatalf("AAAA response counts = qd:%d an:%d ns:%d ar:%d, want 1/0/0/0", r.qd, r.an, r.ns, r.ar)
	}
	if r.qname != host || r.qtype != 28 || r.qclass != 1 {
		t.Fatalf("AAAA response question = %q/%d/%d", r.qname, r.qtype, r.qclass)
	}
	if len(r.answers) != 0 {
		t.Fatalf("AAAA response answers = %d, want 0", len(r.answers))
	}
	if calls := res.Calls(); len(calls) != 0 {
		t.Fatalf("AAAA query called resolver %d times, want 0", len(calls))
	}
}

func TestAnswerDNSRefusals(t *testing.T) {
	allowed := testPolicyWithNetwork(t, policy.NetworkRule{Host: "example.com", Ports: []int{443}})
	cases := []struct {
		name   string
		pol    policy.Policy
		qname  string
		qtype  uint16
		qclass uint16
	}{
		{name: "A without policy", pol: policy.Empty(), qname: "example.com", qtype: 1, qclass: 1},
		{name: "AAAA without policy", pol: policy.Empty(), qname: "example.com", qtype: 28, qclass: 1},
		{name: "unlisted hostname", pol: allowed, qname: "other.example.com", qtype: 1, qclass: 1},
		{name: "unsupported MX type", pol: allowed, qname: "example.com", qtype: 15, qclass: 1},
		{name: "non-IN class", pol: allowed, qname: "example.com", qtype: 1, qclass: 3},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := &fakeNetResolver{addrs: map[string][]netip.Addr{
				"example.com": {netip.MustParseAddr("93.184.216.34")},
			}}
			e := NewEgress(res, &fakeEchoDialer{})
			e.SetPolicy(tc.pol, 1)
			id := uint16(0x3300 + i)
			resp := e.answerDNS(testBuildDNSQuery(id, 0x0100, tc.qname, tc.qtype, tc.qclass))
			if resp == nil {
				t.Fatal("answerDNS returned nil for refused query")
			}
			r := parseTestDNSResponse(t, resp)
			if r.id != id {
				t.Fatalf("response ID = 0x%04x, want 0x%04x", r.id, id)
			}
			if !r.qr() || !r.rd() {
				t.Fatalf("refusal flags = 0x%04x, want QR and RD", r.flags)
			}
			if r.rcode() != 5 {
				t.Fatalf("response rcode = %d, want REFUSED", r.rcode())
			}
			if r.qd != 1 || r.an != 0 || r.ns != 0 || r.ar != 0 {
				t.Fatalf("refusal counts = qd:%d an:%d ns:%d ar:%d, want 1/0/0/0", r.qd, r.an, r.ns, r.ar)
			}
			if r.qname != tc.qname || r.qtype != tc.qtype || r.qclass != tc.qclass {
				t.Fatalf("refusal question = %q/%d/%d, want %q/%d/%d",
					r.qname, r.qtype, r.qclass, tc.qname, tc.qtype, tc.qclass)
			}
			if calls := res.Calls(); len(calls) != 0 {
				t.Fatalf("refused query called resolver %d times, want 0", len(calls))
			}
		})
	}
}

func TestAnswerDNSMalformedQueries(t *testing.T) {
	valid := testBuildDNSQuery(0x4444, 0x0100, "example.com", 1, 1)
	withField := func(src []byte, off int, val uint16) []byte {
		out := append([]byte(nil), src...)
		binary.BigEndian.PutUint16(out[off:off+2], val)
		return out
	}
	truncatedQuestion := testDNSHeader(0x4444, 0x0100, 1, 0, 0, 0)
	zeroQuestionCount := testDNSHeader(0x4444, 0x0100, 0, 0, 0, 0)
	trailing := append(append([]byte(nil), valid...), 0x00)
	truncatedLabel := append(testDNSHeader(0x4444, 0x0100, 1, 0, 0, 0), 0x05, 'a', 'b')
	compressionPointer := append(testDNSHeader(0x4444, 0x0100, 1, 0, 0, 0),
		0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01)

	cases := []struct {
		name    string
		msg     []byte
		wantNil bool
	}{
		{name: "short message", msg: []byte{0x44, 0x44, 0x01, 0x00}, wantNil: true},
		{name: "truncated question", msg: truncatedQuestion},
		{name: "zero question count", msg: zeroQuestionCount},
		{name: "truncated label", msg: truncatedLabel},
		{name: "QR set", msg: withField(valid, 2, 0x8100)},
		{name: "nonzero opcode", msg: withField(valid, 2, 0x0900)},
		{name: "nonzero answer count", msg: withField(valid, 6, 1)},
		{name: "nonzero authority count", msg: withField(valid, 8, 1)},
		{name: "nonzero additional count", msg: withField(valid, 10, 1)},
		{name: "trailing garbage", msg: trailing},
		{name: "compression pointer qname", msg: compressionPointer},
	}

	res := &fakeNetResolver{}
	e := NewEgress(res, &fakeEchoDialer{})
	e.SetPolicy(policy.Empty(), 1)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := e.answerDNS(tc.msg)
			if tc.wantNil {
				if resp != nil {
					t.Fatalf("answerDNS returned %d bytes for short malformed message, want nil", len(resp))
				}
				return
			}
			if resp == nil {
				t.Fatal("answerDNS returned nil, want FORMERR")
			}
			r := parseTestDNSResponse(t, resp)
			if r.id != 0x4444 {
				t.Fatalf("FORMERR ID = 0x%04x, want 0x4444", r.id)
			}
			if !r.qr() {
				t.Fatal("FORMERR response QR bit is not set")
			}
			if r.rcode() != 1 {
				t.Fatalf("response rcode = %d, want FORMERR", r.rcode())
			}
			if r.qd != 0 || r.an != 0 || r.ns != 0 || r.ar != 0 {
				t.Fatalf("FORMERR counts = qd:%d an:%d ns:%d ar:%d, want 0/0/0/0", r.qd, r.an, r.ns, r.ar)
			}
		})
	}
	if calls := res.Calls(); len(calls) != 0 {
		t.Fatalf("malformed queries called resolver %d times, want 0", len(calls))
	}
}

func TestHostnameCoveredAnyPort(t *testing.T) {
	p := testPolicyWithNetwork(t,
		policy.NetworkRule{Host: "example.com", Ports: []int{443}},
		policy.NetworkRule{Host: "*.example.org", Ports: []int{8443}},
	)
	cases := []struct {
		host string
		want bool
	}{
		{host: "example.com", want: true},
		{host: "EXAMPLE.COM", want: true},
		{host: "sub.example.com", want: false},
		{host: "example.org", want: false},
		{host: "www.example.org", want: true},
		{host: "a.b.example.org", want: true},
		{host: "notexample.com", want: false},
		{host: "example.com.evil", want: false},
		{host: "", want: false},
	}
	for _, tc := range cases {
		if got := policy.HostnameLookupAllowed(p, tc.host, policy.UnknownPort); got != tc.want {
			t.Errorf("HostnameLookupAllowed(%q, any port) = %v, want %v", tc.host, got, tc.want)
		}
	}
	if policy.HostnameLookupAllowed(policy.Empty(), "example.com", policy.UnknownPort) {
		t.Error("HostnameLookupAllowed(empty policy) = true, want false")
	}
}
