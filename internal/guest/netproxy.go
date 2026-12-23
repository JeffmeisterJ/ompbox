package guest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	redirectListenAddr = "127.0.0.1:3129"
	dnsListenAddr      = "127.0.0.1:53"
	upstreamProxyAddr  = "10.0.2.100:3128"
	upstreamDNSAddr    = "10.0.2.100:5353"
	maxHTTPHeader      = 32 * 1024
	maxDNSMessage      = 4096
	connectTimeout     = 10 * time.Second
	headerTimeout      = 15 * time.Second
	dnsTimeout         = 5 * time.Second
	dnsClientTimeout   = 60 * time.Second
	soOriginalDst      = 80
)

// RunNetProxy runs the unprivileged guest-side transparent TCP redirector and
// DNS forwarder. It blocks until a listener fails.
func RunNetProxy() error {
	redirectLn, err := net.Listen("tcp", redirectListenAddr)
	if err != nil {
		return fmt.Errorf("netproxy: listen TCP redirector %s: %w", redirectListenAddr, err)
	}
	dnsTCP, err := net.Listen("tcp", dnsListenAddr)
	if err != nil {
		_ = redirectLn.Close()
		return fmt.Errorf("netproxy: listen TCP DNS %s: %w", dnsListenAddr, err)
	}
	dnsUDP, err := net.ListenPacket("udp", dnsListenAddr)
	if err != nil {
		_ = redirectLn.Close()
		_ = dnsTCP.Close()
		return fmt.Errorf("netproxy: listen UDP DNS %s: %w", dnsListenAddr, err)
	}

	errCh := make(chan error, 3)
	go func() { errCh <- serveRedirector(redirectLn) }()
	go func() { errCh <- serveDNSTCP(dnsTCP) }()
	go func() { errCh <- serveDNSUDP(dnsUDP) }()

	err = <-errCh
	_ = redirectLn.Close()
	_ = dnsTCP.Close()
	_ = dnsUDP.Close()
	if err == nil {
		err = fmt.Errorf("listener stopped unexpectedly")
	}
	return err
}

func isTemporaryAcceptError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func serveRedirector(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if isTemporaryAcceptError(err) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return fmt.Errorf("netproxy: redirector accept: %w", err)
		}
		go func() {
			if err := handleRedirectConn(conn); err != nil {
				log.Printf("netproxy: redirected connection %s: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

func handleRedirectConn(conn net.Conn) error {
	defer conn.Close()
	client, ok := conn.(*net.TCPConn)
	if !ok {
		return fmt.Errorf("unexpected connection type %T", conn)
	}
	if err := conn.SetDeadline(time.Now().Add(headerTimeout)); err != nil {
		return fmt.Errorf("set client deadline: %w", err)
	}
	ip, port, err := originalDst(client)
	if err != nil {
		return err
	}

	proxyConn, err := net.DialTimeout("tcp", upstreamProxyAddr, connectTimeout)
	if err != nil {
		return fmt.Errorf("connect host proxy %s: %w", upstreamProxyAddr, err)
	}
	defer proxyConn.Close()
	if err := proxyConn.SetDeadline(time.Now().Add(headerTimeout)); err != nil {
		return fmt.Errorf("set proxy deadline: %w", err)
	}

	authority := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	if err := writeAll(proxyConn, []byte(req)); err != nil {
		return fmt.Errorf("send CONNECT %s: %w", authority, err)
	}

	br := bufio.NewReaderSize(proxyConn, 4096)
	header, err := readHTTPHeader(br, maxHTTPHeader)
	if err != nil {
		return fmt.Errorf("read proxy CONNECT response for %s: %w", authority, err)
	}
	if err := checkConnectStatus(header); err != nil {
		return fmt.Errorf("proxy CONNECT %s: %w", authority, err)
	}

	if err := conn.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear client deadline: %w", err)
	}
	if err := proxyConn.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear proxy deadline: %w", err)
	}
	relay(conn, proxyConn, br)
	return nil
}

func readHTTPHeader(r *bufio.Reader, limit int) ([]byte, error) {
	buf := make([]byte, 0, 256)
	for {
		b, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return nil, fmt.Errorf("connection closed after %d header bytes", len(buf))
			}
			return nil, err
		}
		buf = append(buf, b)
		if len(buf) > limit {
			return nil, fmt.Errorf("HTTP response header exceeds %d bytes", limit)
		}
		if len(buf) >= 4 && bytes.Equal(buf[len(buf)-4:], []byte("\r\n\r\n")) {
			return buf, nil
		}
	}
}

func checkConnectStatus(header []byte) error {
	line, _, _ := strings.Cut(string(header), "\r\n")
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return fmt.Errorf("malformed status line %q", line)
	}
	if fields[1] != "200" {
		return fmt.Errorf("proxy denied with status %q", line)
	}
	return nil
}

func relay(client, proxy net.Conn, proxyReader io.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(proxy, client)
		if tc, ok := proxy.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = proxy.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, proxyReader)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	wg.Wait()
}

func originalDst(c *net.TCPConn) (net.IP, int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, 0, fmt.Errorf("get raw conn: %w", err)
	}
	var (
		sa    [16]byte
		opErr error
		ip    net.IP
		port  int
	)
	if err := raw.Control(func(fd uintptr) {
		optLen := uint32(len(sa))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&sa[0])),
			uintptr(unsafe.Pointer(&optLen)),
			0,
		)
		if errno != 0 {
			opErr = errno
			return
		}
		if optLen < 8 {
			opErr = fmt.Errorf("SO_ORIGINAL_DST returned %d bytes", optLen)
			return
		}
		family := *(*uint16)(unsafe.Pointer(&sa[0]))
		if family != syscall.AF_INET {
			opErr = fmt.Errorf("SO_ORIGINAL_DST family %d is not IPv4", family)
			return
		}
		port = int(binary.BigEndian.Uint16(sa[2:4]))
		ip = net.IPv4(sa[4], sa[5], sa[6], sa[7])
	}); err != nil {
		return nil, 0, fmt.Errorf("getsockopt SO_ORIGINAL_DST: %w", err)
	}
	if opErr != nil {
		return nil, 0, fmt.Errorf("getsockopt SO_ORIGINAL_DST: %w", opErr)
	}
	if port == 0 || ip == nil {
		return nil, 0, fmt.Errorf("SO_ORIGINAL_DST returned empty destination")
	}
	return ip, port, nil
}

func serveDNSTCP(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if isTemporaryAcceptError(err) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return fmt.Errorf("netproxy: DNS TCP accept: %w", err)
		}
		go handleDNSTCPConn(conn)
	}
}

func handleDNSTCPConn(conn net.Conn) {
	defer conn.Close()
	for {
		if err := conn.SetReadDeadline(time.Now().Add(dnsClientTimeout)); err != nil {
			return
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				log.Printf("netproxy: DNS TCP read length from %s: %v", conn.RemoteAddr(), err)
			}
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n == 0 || n > maxDNSMessage {
			log.Printf("netproxy: DNS TCP query length %d from %s rejected", n, conn.RemoteAddr())
			return
		}
		query := make([]byte, n)
		if _, err := io.ReadFull(conn, query); err != nil {
			log.Printf("netproxy: DNS TCP read query from %s: %v", conn.RemoteAddr(), err)
			return
		}
		resp, err := forwardDNS(query)
		if err != nil {
			log.Printf("netproxy: DNS TCP forward from %s: %v", conn.RemoteAddr(), err)
			return
		}
		if err := conn.SetWriteDeadline(time.Now().Add(dnsClientTimeout)); err != nil {
			return
		}
		var respLen [2]byte
		binary.BigEndian.PutUint16(respLen[:], uint16(len(resp)))
		if err := writeAll(conn, respLen[:]); err != nil {
			return
		}
		if err := writeAll(conn, resp); err != nil {
			return
		}
	}
}

func serveDNSUDP(pc net.PacketConn) error {
	buf := make([]byte, maxDNSMessage)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("netproxy: DNS UDP read: %w", err)
		}
		if n == 0 {
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			resp, err := forwardDNS(query)
			if err != nil {
				log.Printf("netproxy: DNS UDP forward from %s: %v", addr, err)
				return
			}
			if _, err := pc.WriteTo(resp, addr); err != nil {
				log.Printf("netproxy: DNS UDP reply to %s: %v", addr, err)
			}
		}()
	}
}

func forwardDNS(query []byte) ([]byte, error) {
	if len(query) == 0 || len(query) > maxDNSMessage {
		return nil, fmt.Errorf("DNS query length %d out of range", len(query))
	}
	conn, err := net.DialTimeout("tcp", upstreamDNSAddr, dnsTimeout)
	if err != nil {
		return nil, fmt.Errorf("connect DNS gateway %s: %w", upstreamDNSAddr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(dnsTimeout)); err != nil {
		return nil, fmt.Errorf("set DNS gateway deadline: %w", err)
	}
	var reqLen [2]byte
	binary.BigEndian.PutUint16(reqLen[:], uint16(len(query)))
	if err := writeAll(conn, reqLen[:]); err != nil {
		return nil, fmt.Errorf("write DNS query length: %w", err)
	}
	if err := writeAll(conn, query); err != nil {
		return nil, fmt.Errorf("write DNS query: %w", err)
	}
	var respLenBuf [2]byte
	if _, err := io.ReadFull(conn, respLenBuf[:]); err != nil {
		return nil, fmt.Errorf("read DNS response length: %w", err)
	}
	respLen := int(binary.BigEndian.Uint16(respLenBuf[:]))
	if respLen == 0 || respLen > maxDNSMessage {
		return nil, fmt.Errorf("DNS response length %d out of range", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, fmt.Errorf("read DNS response: %w", err)
	}
	return resp, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
