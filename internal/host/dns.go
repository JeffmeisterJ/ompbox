package host

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"omp-sandbox/internal/policy"
)

const (
	dnsMaxQuery = 4096
	dnsTTL      = 60
)

func (e *Egress) handleDNS(conn net.Conn) {
	defer conn.Close()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		msg, err := readDNSMessage(conn)
		if err != nil {
			return
		}
		resp := e.answerDNS(msg)
		if resp == nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := writeDNSMessage(conn, resp); err != nil {
			return
		}
	}
}

func readDNSMessage(r io.Reader) ([]byte, error) {
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n < 12 || n > dnsMaxQuery {
		return nil, errors.New("DNS message size out of bounds")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeDNSMessage(w io.Writer, msg []byte) error {
	if len(msg) > 65535 {
		return errors.New("DNS response too large")
	}
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(msg)))
	if _, err := w.Write(lb[:]); err != nil {
		return err
	}
	_, err := w.Write(msg)
	return err
}

// parseDNSQuery accepts only a standard one-question query with no answer or
// authority records. Returns raw question wire bytes.
func parseDNSQuery(msg []byte) (id uint16, flags uint16, qname string, qtype, qclass uint16, question []byte, ok bool) {
	if len(msg) < 12 {
		return
	}
	id = binary.BigEndian.Uint16(msg[0:2])
	flags = binary.BigEndian.Uint16(msg[2:4])
	qd := binary.BigEndian.Uint16(msg[4:6])
	an := binary.BigEndian.Uint16(msg[6:8])
	ns := binary.BigEndian.Uint16(msg[8:10])
	ar := binary.BigEndian.Uint16(msg[10:12])
	if flags&0x8000 != 0 || (flags>>11)&0x0f != 0 { // response or non-QUERY opcode
		return
	}
	if qd != 1 || an != 0 || ns != 0 || ar != 0 {
		return
	}
	off := 12
	var labels []byte
	total := 0
	for {
		if off >= len(msg) {
			return
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || l > 63 {
			return
		}
		if off+l > len(msg) || total+l+1 > 255 {
			return
		}
		if len(labels) > 0 {
			labels = append(labels, '.')
			total++
		}
		labels = append(labels, msg[off:off+l]...)
		total += l
		off += l
	}
	if off+4 > len(msg) {
		return
	}
	qtype = binary.BigEndian.Uint16(msg[off : off+2])
	qclass = binary.BigEndian.Uint16(msg[off+2 : off+4])
	off += 4
	if off != len(msg) {
		return
	}
	qname = string(labels)
	question = append([]byte(nil), msg[12:off]...)
	ok = true
	return
}

func (e *Egress) answerDNS(msg []byte) []byte {
	id, flags, qname, qtype, qclass, question, ok := parseDNSQuery(msg)
	if !ok {
		// If there is a parseable header ID, return FORMERR; otherwise drop.
		if len(msg) >= 12 {
			return dnsErrorResponse(binary.BigEndian.Uint16(msg[0:2]), binary.BigEndian.Uint16(msg[2:4]), nil, 1)
		}
		return nil
	}
	// Standard class IN only. Unsupported classes/types are refused.
	if qclass != 1 {
		return dnsErrorResponse(id, flags, question, 5)
	}
	norm, err := policy.NormalizeHost(qname)
	if err != nil || (len(norm) > 0 && norm[0] == '*') {
		return dnsErrorResponse(id, flags, question, 5)
	}
	p := e.currentPolicy()
	if !hostnameCoveredAnyPort(p, norm) {
		return dnsErrorResponse(id, flags, question, 5)
	}
	switch qtype {
	case 28: // AAAA: allowed qname, deliberately no AAAA answers (IPv4-only guest)
		return dnsResponse(id, flags, question, 0, nil)
	case 1: // A
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		addrs, err := e.resolver.LookupNetIP(ctx, "ip4", norm)
		if err != nil {
			return dnsErrorResponse(id, flags, question, 2) // SERVFAIL
		}
		p = e.currentPolicy()
		if !hostnameCoveredAnyPort(p, norm) {
			return dnsErrorResponse(id, flags, question, 5)
		}
		answers := make([][4]byte, 0, len(addrs))
		seen := map[netip.Addr]bool{}
		for _, a := range addrs {
			a = a.Unmap()
			if !a.Is4() || seen[a] {
				continue
			}
			seen[a] = true
			if !isGlobalIPv4(a) && !policy.CIDRCoversAddressAnyPort(p, a) {
				continue
			}
			answers = append(answers, a.As4())
			if len(answers) >= 32 {
				break
			}
		}
		return dnsResponse(id, flags, question, 0, answers)
	default:
		return dnsErrorResponse(id, flags, question, 5) // REFUSED unsupported type
	}
}

func hostnameCoveredAnyPort(p policy.Policy, host string) bool {
	for _, r := range p.Network {
		if r.Host != "" && policy.HostnameMatches(r.Host, host) {
			return true
		}
	}
	return false
}

func dnsErrorResponse(id, origFlags uint16, question []byte, rcode byte) []byte {
	// Preserve RD, set QR and RA.
	flags := uint16(0x8000) | (origFlags & 0x0100) | 0x0080 | uint16(rcode&0x0f)
	out := make([]byte, 12, 12+len(question))
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	if len(question) > 0 {
		binary.BigEndian.PutUint16(out[4:6], 1)
		out = append(out, question...)
	}
	return out
}

func dnsResponse(id, origFlags uint16, question []byte, rcode byte, answers [][4]byte) []byte {
	flags := uint16(0x8000) | (origFlags & 0x0100) | 0x0080 | uint16(rcode&0x0f)
	out := make([]byte, 12, 12+len(question)+len(answers)*16)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(answers)))
	out = append(out, question...)
	for _, a := range answers {
		out = append(out, 0xc0, 0x0c) // pointer to qname at offset 12
		var rr [14]byte
		binary.BigEndian.PutUint16(rr[0:2], 1) // A
		binary.BigEndian.PutUint16(rr[2:4], 1) // IN
		binary.BigEndian.PutUint32(rr[4:8], dnsTTL)
		binary.BigEndian.PutUint16(rr[8:10], 4)
		copy(rr[10:14], a[:])
		out = append(out, rr[:]...)
	}
	return out
}
