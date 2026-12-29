package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	MaxShares       = 16
	MaxNetRules     = 256
	MaxPortForwards = 32
	MaxUSBRules     = 8
	PolicyVersion   = 1

	CWDSource     = "cwd"
	FullPortFirst = 0
	FullPortLast  = 65535
	UnknownPort   = -1
)

var (
	shareNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	hex4Re      = regexp.MustCompile(`^[0-9a-fA-F]{4}$`)
	labelRe     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

type Mode string

const (
	RO Mode = "ro"
	RW Mode = "rw"
)

type Share struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	Mode   Mode   `json:"mode"`
	ID     string `json:"id"`
}

type NetworkAction string

const (
	NetworkAllow NetworkAction = "allow"
	NetworkDeny  NetworkAction = "deny"
)

// PortRange is an inclusive port interval. Port 0 is valid (for example in
// socket APIs where port 0 requests an ephemeral port).
type PortRange struct {
	From int `json:"from"`
	To   int `json:"to"`
}

type NetworkRule struct {
	ID         string        `json:"id"`
	Action     NetworkAction `json:"action"`
	Host       string        `json:"host,omitempty"`
	CIDR       string        `json:"cidr,omitempty"`
	Ports      []int         `json:"ports,omitempty"`
	PortRanges []PortRange   `json:"port_ranges,omitempty"`
}

// PortForward maps a host loopback TCP port to a TCP endpoint inside the VM.
// GuestAddress defaults to 127.0.0.1 when empty; the host side is always a
// loopback listener managed by the supervisor's engine.
type PortForward struct {
	ID           string `json:"id" yaml:"id"`
	HostPort     int    `json:"host_port" yaml:"host_port"`
	GuestAddress string `json:"guest_address,omitempty" yaml:"guest_address,omitempty"`
	GuestPort    int    `json:"guest_port" yaml:"guest_port"`
}

type USBRule struct {
	ID      string `json:"id"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Serial  string `json:"serial,omitempty"`
	Port    string `json:"port,omitempty"`
}

type Policy struct {
	Version      int           `json:"version"`
	Generation   uint64        `json:"generation"`
	Shares       []Share       `json:"shares"`
	Network      []NetworkRule `json:"network"`
	USB          []USBRule     `json:"usb"`
	PortForwards []PortForward `json:"port_forwards,omitempty"`
}

func Empty() Policy {
	return Policy{Version: PolicyVersion, Shares: []Share{}, Network: []NetworkRule{}, USB: []USBRule{}, PortForwards: []PortForward{}}
}

func (p Policy) Clone() Policy {
	q := p
	q.Shares = append([]Share(nil), p.Shares...)
	q.Network = make([]NetworkRule, len(p.Network))
	for i, r := range p.Network {
		r.Ports = append([]int(nil), r.Ports...)
		r.PortRanges = append([]PortRange(nil), r.PortRanges...)
		q.Network[i] = r
	}
	q.USB = append([]USBRule(nil), p.USB...)
	q.PortForwards = append([]PortForward(nil), p.PortForwards...)
	return q
}

// Normalize validates and canonicalizes a policy and all its entries.
func Normalize(p Policy) (Policy, error) {
	p.Version = PolicyVersion
	if p.Shares == nil {
		p.Shares = []Share{}
	}
	if p.Network == nil {
		p.Network = []NetworkRule{}
	}
	if p.USB == nil {
		p.USB = []USBRule{}
	}
	if p.PortForwards == nil {
		p.PortForwards = []PortForward{}
	}
	if len(p.Shares) > MaxShares {
		return p, fmt.Errorf("too many shares: %d > %d", len(p.Shares), MaxShares)
	}
	if len(p.Network) > MaxNetRules {
		return p, fmt.Errorf("too many network rules: %d > %d", len(p.Network), MaxNetRules)
	}
	if len(p.USB) > MaxUSBRules {
		return p, fmt.Errorf("too many USB rules: %d > %d", len(p.USB), MaxUSBRules)
	}
	if len(p.PortForwards) > MaxPortForwards {
		return p, fmt.Errorf("too many port forwards: %d > %d", len(p.PortForwards), MaxPortForwards)
	}

	shareNames := map[string]bool{}
	shareSources := map[string]bool{}
	shares := make([]Share, 0, len(p.Shares))
	for _, s := range p.Shares {
		ns, err := NormalizeShare(s)
		if err != nil {
			return p, err
		}
		if shareNames[ns.Name] {
			return p, fmt.Errorf("duplicate share name %q", ns.Name)
		}
		if shareSources[ns.Source] {
			return p, fmt.Errorf("duplicate share source %q", ns.Source)
		}
		shareNames[ns.Name] = true
		shareSources[ns.Source] = true
		shares = append(shares, ns)
	}
	sort.Slice(shares, func(i, j int) bool { return shares[i].Name < shares[j].Name })
	p.Shares = shares

	netSeen := map[string]bool{}
	network := make([]NetworkRule, 0, len(p.Network))
	for _, r := range p.Network {
		nr, err := NormalizeNetworkRule(r)
		if err != nil {
			return p, err
		}
		key := nr.semanticKey()
		if netSeen[key] {
			return p, fmt.Errorf("duplicate network rule %s", key)
		}
		netSeen[key] = true
		network = append(network, nr)
	}
	sort.Slice(network, func(i, j int) bool { return network[i].ID < network[j].ID })
	p.Network = network

	usbSeen := map[string]bool{}
	usb := make([]USBRule, 0, len(p.USB))
	for _, r := range p.USB {
		nr, err := NormalizeUSBRule(r)
		if err != nil {
			return p, err
		}
		key := nr.semanticKey()
		if usbSeen[key] {
			return p, fmt.Errorf("duplicate USB rule %s", key)
		}
		usbSeen[key] = true
		usb = append(usb, nr)
	}
	sort.Slice(usb, func(i, j int) bool { return usb[i].ID < usb[j].ID })
	p.USB = usb

	forwardSeen := map[string]bool{}
	forwardHostPorts := map[int]bool{}
	forwards := make([]PortForward, 0, len(p.PortForwards))
	for _, f := range p.PortForwards {
		nf, err := NormalizePortForward(f)
		if err != nil {
			return p, err
		}
		key := nf.semanticKey()
		if forwardSeen[key] {
			return p, fmt.Errorf("duplicate port forward %s", key)
		}
		if forwardHostPorts[nf.HostPort] {
			return p, fmt.Errorf("duplicate forwarded host port %d", nf.HostPort)
		}
		forwardSeen[key] = true
		forwardHostPorts[nf.HostPort] = true
		forwards = append(forwards, nf)
	}
	sort.Slice(forwards, func(i, j int) bool { return forwards[i].ID < forwards[j].ID })
	p.PortForwards = forwards
	return p, nil
}

// NormalizeShare validates syntax only. Existing share sources may disappear
// without blocking load or revocation; adding a share checks the source with
// ValidateNewShareSource.
// IsCWDSource reports whether source is the special source token "cwd". It
// resolves to the working directory of the running ompbox supervisor.
func IsCWDSource(source string) bool {
	return strings.EqualFold(strings.TrimSpace(source), CWDSource)
}

func NormalizeShare(s Share) (Share, error) {
	if !shareNameRe.MatchString(s.Name) {
		return s, fmt.Errorf("invalid share name %q (use [a-z0-9][a-z0-9_-]{0,31})", s.Name)
	}
	if s.Mode != RO && s.Mode != RW {
		return s, fmt.Errorf("invalid share mode %q", s.Mode)
	}
	if IsCWDSource(s.Source) {
		s.Source = CWDSource
	} else {
		if !filepath.IsAbs(s.Source) {
			return s, fmt.Errorf("share source must be an absolute path or %q: %q", CWDSource, s.Source)
		}
		s.Source = filepath.Clean(s.Source)
	}
	s.ID = "fs-" + shortHash(s.Name+"\x00"+s.Source)
	return s, nil
}

// ValidateShareSource checks only the new source directory when adding a share.
func ValidateNewShareSource(source string) (string, error) {
	if IsCWDSource(source) {
		return CWDSource, nil
	}
	if !filepath.IsAbs(source) {
		return "", fmt.Errorf("share source must be an absolute path or %q: %q", CWDSource, source)
	}
	canon, err := filepath.EvalSymlinks(source)
	if err != nil {
		return "", fmt.Errorf("share source %q: %w", source, err)
	}
	fi, err := os.Stat(canon)
	if err != nil {
		return "", fmt.Errorf("share source %q: %w", source, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("share source is not a directory: %q", source)
	}
	return filepath.Clean(canon), nil
}

// ValidatePolicyFilesystem validates existing entries without requiring their
// sources to still exist. Used when removing a dangling share.
func ValidatePolicyFilesystem(p Policy) error { return nil }

func NormalizeNetworkRule(r NetworkRule) (NetworkRule, error) {
	if r.Action == "" {
		r.Action = NetworkAllow
	}
	if r.Action != NetworkAllow && r.Action != NetworkDeny {
		return r, fmt.Errorf("invalid network rule action %q (use allow or deny)", r.Action)
	}
	if (r.Host == "") == (r.CIDR == "") {
		return r, errors.New("network rule needs exactly one of host or cidr")
	}
	ports, ranges, err := normalizePortSets(r.Ports, r.PortRanges)
	if err != nil {
		return r, err
	}
	r.Ports = ports
	r.PortRanges = ranges
	if r.Host != "" {
		raw := strings.TrimSpace(r.Host)
		if addr, err := netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap()
			if !addr.Is4() {
				return r, fmt.Errorf("only IPv4 host addresses are supported: %q", r.Host)
			}
			r.Host = addr.String()
		} else {
			h, err := NormalizeHost(r.Host)
			if err != nil {
				return r, err
			}
			r.Host = h
		}
		r.CIDR = ""
	} else {
		c, err := NormalizeCIDR(r.CIDR)
		if err != nil {
			return r, err
		}
		prefix, err := netip.ParsePrefix(c)
		if err != nil {
			return r, err
		}
		if prefix.Bits() == 32 {
			// A single-address network is a host rule, so host rules take
			// precedence over broader network rules consistently.
			r.Host = prefix.Addr().Unmap().String()
			r.CIDR = ""
		} else {
			r.CIDR = c
			r.Host = ""
		}
	}
	r.ID = "net-" + shortHash(r.semanticKey())
	return r, nil
}

func NormalizePortForward(f PortForward) (PortForward, error) {
	if f.HostPort < 1 || f.HostPort > FullPortLast {
		return f, fmt.Errorf("invalid host port %d (use 1-65535)", f.HostPort)
	}
	if f.GuestPort < 1 || f.GuestPort > FullPortLast {
		return f, fmt.Errorf("invalid guest port %d (use 1-65535)", f.GuestPort)
	}
	address := strings.TrimSpace(f.GuestAddress)
	if address == "" {
		address = "127.0.0.1"
	}
	addr, err := netip.ParseAddr(address)
	if err != nil || !addr.Is4() {
		return f, fmt.Errorf("guest address must be an IPv4 address: %q", f.GuestAddress)
	}
	f.GuestAddress = addr.Unmap().String()
	f.ID = "fwd-" + shortHash(f.semanticKey())
	return f, nil
}

func (f PortForward) semanticKey() string {
	return fmt.Sprintf("host=%d|guest=%s:%d", f.HostPort, f.GuestAddress, f.GuestPort)
}

func (f PortForward) String() string {
	return fmt.Sprintf("127.0.0.1:%d -> %s:%d", f.HostPort, f.GuestAddress, f.GuestPort)
}

// SamePortForward compares semantic content, ignoring the derived stable ID.
func SamePortForward(a, b PortForward) bool {
	return a.HostPort == b.HostPort && a.GuestAddress == b.GuestAddress && a.GuestPort == b.GuestPort
}

func NormalizeHost(h string) (string, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", errors.New("empty host")
	}
	if strings.HasPrefix(h, "*.") {
		suffix := strings.TrimPrefix(h, "*.")
		if err := validateHostname(suffix); err != nil {
			return "", fmt.Errorf("invalid wildcard host %q: %w", h, err)
		}
		return "*." + suffix, nil
	}
	if err := validateHostname(h); err != nil {
		return "", fmt.Errorf("invalid hostname %q: %w", h, err)
	}
	return h, nil
}

func validateHostname(h string) error {
	if len(h) == 0 || len(h) > 253 {
		return errors.New("hostname length must be 1-253")
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return fmt.Errorf("invalid label %q", l)
		}
	}
	return nil
}

func NormalizeCIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		return "", fmt.Errorf("CIDR %q needs a prefix length", s)
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("invalid IPv4 CIDR %q: %w", s, err)
	}
	if !p.Addr().Is4() {
		return "", fmt.Errorf("only IPv4 CIDR rules are supported: %q", s)
	}
	if p.Bits() < 0 || p.Bits() > 32 {
		return "", fmt.Errorf("invalid IPv4 CIDR %q", s)
	}
	return p.Masked().String(), nil
}

// ParsePortRanges parses comma/space-separated ports and inclusive ranges such
// as "80,443,8000-9000". An empty value means the full range 0-65535. Single
// ports are returned in Ports and multi-port spans in PortRanges, both in
// canonical disjoint form.
func ParsePortRanges(s string) ([]int, []PortRange, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	if len(fields) == 0 {
		return nil, []PortRange{{From: FullPortFirst, To: FullPortLast}}, nil
	}
	ports := make([]int, 0, len(fields))
	ranges := make([]PortRange, 0, len(fields))
	for _, raw := range fields {
		f := strings.TrimSpace(raw)
		if f == "" {
			continue
		}
		if strings.Contains(f, "-") {
			parts := strings.Split(f, "-")
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				return nil, nil, fmt.Errorf("invalid port range %q", f)
			}
			from, err := parsePortNumber(parts[0], f)
			if err != nil {
				return nil, nil, err
			}
			to, err := parsePortNumber(parts[1], f)
			if err != nil {
				return nil, nil, err
			}
			if from > to {
				return nil, nil, fmt.Errorf("invalid port range %q: %d > %d", f, from, to)
			}
			ranges = append(ranges, PortRange{From: from, To: to})
			continue
		}
		p, err := parsePortNumber(f, f)
		if err != nil {
			return nil, nil, err
		}
		ports = append(ports, p)
	}
	return normalizePortSets(ports, ranges)
}

func parsePortNumber(s, original string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("invalid port %q", original)
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid port %q (must be 0-65535)", original)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < FullPortFirst || n > FullPortLast {
		return 0, fmt.Errorf("invalid port %q (must be 0-65535)", original)
	}
	return n, nil
}

func normalizePortSets(ports []int, ranges []PortRange) ([]int, []PortRange, error) {
	intervals := make([]PortRange, 0, len(ports)+len(ranges))
	for _, p := range ports {
		if p < FullPortFirst || p > FullPortLast {
			return nil, nil, fmt.Errorf("invalid port %d (must be 0-65535)", p)
		}
		intervals = append(intervals, PortRange{From: p, To: p})
	}
	for _, r := range ranges {
		if r.From < FullPortFirst || r.To > FullPortLast || r.From > r.To {
			return nil, nil, fmt.Errorf("invalid port range %d-%d (must satisfy 0 <= from <= to <= 65535)", r.From, r.To)
		}
		intervals = append(intervals, r)
	}
	if len(intervals) == 0 {
		intervals = append(intervals, PortRange{From: FullPortFirst, To: FullPortLast})
	}
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].From == intervals[j].From {
			return intervals[i].To < intervals[j].To
		}
		return intervals[i].From < intervals[j].From
	})
	merged := make([]PortRange, 0, len(intervals))
	for _, r := range intervals {
		if len(merged) == 0 || r.From > merged[len(merged)-1].To+1 {
			merged = append(merged, r)
			continue
		}
		if r.To > merged[len(merged)-1].To {
			merged[len(merged)-1].To = r.To
		}
	}
	outPorts := []int{}
	outRanges := []PortRange{}
	for _, r := range merged {
		if r.From == r.To {
			outPorts = append(outPorts, r.From)
		} else {
			outRanges = append(outRanges, r)
		}
	}
	return outPorts, outRanges, nil
}

// PortIntervals returns all ports covered by r in sorted canonical intervals.
func (r NetworkRule) PortIntervals() []PortRange {
	intervals := make([]PortRange, 0, len(r.Ports)+len(r.PortRanges))
	for _, p := range r.Ports {
		intervals = append(intervals, PortRange{From: p, To: p})
	}
	for _, pr := range r.PortRanges {
		intervals = append(intervals, pr)
	}
	if len(intervals) == 0 {
		return []PortRange{{From: FullPortFirst, To: FullPortLast}}
	}
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].From == intervals[j].From {
			return intervals[i].To < intervals[j].To
		}
		return intervals[i].From < intervals[j].From
	})
	merged := make([]PortRange, 0, len(intervals))
	for _, p := range intervals {
		if len(merged) == 0 || p.From > merged[len(merged)-1].To+1 {
			merged = append(merged, p)
			continue
		}
		if p.To > merged[len(merged)-1].To {
			merged[len(merged)-1].To = p.To
		}
	}
	return merged
}

// ContainsPort reports whether port is included in the rule's ports/ranges.
func (r NetworkRule) ContainsPort(port int) bool {
	if len(r.Ports) == 0 && len(r.PortRanges) == 0 {
		return port >= FullPortFirst && port <= FullPortLast
	}
	for _, p := range r.Ports {
		if p == port {
			return true
		}
	}
	for _, pr := range r.PortRanges {
		if port >= pr.From && port <= pr.To {
			return true
		}
	}
	return false
}

// PortsString formats the rule ports compactly, e.g. "80,443,8000-9000".
func (r NetworkRule) PortsString() string {
	parts := make([]string, 0, len(r.PortRanges)+len(r.Ports))
	for _, pr := range r.PortIntervals() {
		if pr.From == pr.To {
			parts = append(parts, strconv.Itoa(pr.From))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", pr.From, pr.To))
		}
	}
	return strings.Join(parts, ",")
}

func NormalizeUSBRule(r USBRule) (USBRule, error) {
	r.Vendor = strings.ToLower(strings.TrimSpace(r.Vendor))
	r.Product = strings.ToLower(strings.TrimSpace(r.Product))
	if !hex4Re.MatchString(r.Vendor) {
		return r, fmt.Errorf("USB vendor must be four hex digits: %q", r.Vendor)
	}
	if !hex4Re.MatchString(r.Product) {
		return r, fmt.Errorf("USB product must be four hex digits: %q", r.Product)
	}
	r.Serial = strings.TrimSpace(r.Serial)
	r.Port = strings.TrimSpace(r.Port)
	if r.Serial == "" && r.Port == "" {
		return r, errors.New("USB rule requires serial and/or port")
	}
	if r.Port != "" {
		if err := ValidateUSBSysfsPort(r.Port); err != nil {
			return r, err
		}
	}
	if strings.ContainsAny(r.Serial, "\x00\r\n") {
		return r, errors.New("USB serial contains control characters")
	}
	r.ID = "usb-" + shortHash(r.semanticKey())
	return r, nil
}

func ValidateUSBSysfsPort(port string) error {
	// Top-level sysfs USB bus-port names, e.g. 3-2 or 3-2.1.
	if port == "" || len(port) > 32 {
		return fmt.Errorf("invalid USB port %q", port)
	}
	parts := strings.Split(port, "-")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return fmt.Errorf("invalid USB port %q", port)
	}
	for _, part := range []string{parts[0], parts[1]} {
		for _, seg := range strings.Split(part, ".") {
			if seg == "" {
				return fmt.Errorf("invalid USB port %q", port)
			}
			for _, c := range seg {
				if c < '0' || c > '9' {
					return fmt.Errorf("invalid USB port %q", port)
				}
			}
		}
	}
	return nil
}

func (r NetworkRule) semanticKey() string {
	ports := r.PortsString()
	action := string(r.Action)
	if action == "" {
		action = string(NetworkAllow)
	}
	if r.Host != "" {
		return "action=" + action + "|host=" + r.Host + "|ports=" + ports
	}
	return "action=" + action + "|cidr=" + r.CIDR + "|ports=" + ports
}

func (r USBRule) semanticKey() string {
	return "vendor=" + r.Vendor + "|product=" + r.Product + "|serial=" + r.Serial + "|port=" + r.Port
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

// HostnameMatches matches exact hostnames and *.suffix wildcards. The suffix
// apex itself is not matched by *.suffix.
func HostnameMatches(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*.")
		return strings.HasSuffix(host, "."+suffix) && len(host) > len(suffix)+1
	}
	return host == pattern
}

func networkHostIP(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return netip.Addr{}, false
	}
	return addr, true
}

// RuleMatchesHostPort matches a hostname/wildcard host rule against a DNS
// hostname. Exact-IP host rules are matched only against resolved addresses.
func ruleMatchesHostname(r NetworkRule, host string) bool {
	if r.Host == "" {
		return false
	}
	if _, ok := networkHostIP(r.Host); ok {
		return false
	}
	return HostnameMatches(r.Host, host)
}

func RuleMatchesHostPort(r NetworkRule, host string, port int) bool {
	if !r.ContainsPort(port) {
		return false
	}
	return ruleMatchesHostname(r, host)
}

func RuleMatchesCIDRPort(r NetworkRule, addr netip.Addr, port int) bool {
	if r.CIDR == "" || !r.ContainsPort(port) {
		return false
	}
	p, err := netip.ParsePrefix(r.CIDR)
	if err != nil || !addr.Is4() {
		return false
	}
	return p.Contains(addr.Unmap())
}

// RuleMatchesAddressPort matches a rule whose target is an address: either an
// exact-IPv4 host rule or a network CIDR rule.
func RuleMatchesAddressPort(r NetworkRule, addr netip.Addr, port int) bool {
	if !r.ContainsPort(port) || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return false
	}
	if r.Host != "" {
		ip, ok := networkHostIP(r.Host)
		return ok && ip == addr
	}
	if r.CIDR != "" {
		p, err := netip.ParsePrefix(r.CIDR)
		return err == nil && p.Contains(addr)
	}
	return false
}

func mergeIntervals(intervals []PortRange) []PortRange {
	if len(intervals) == 0 {
		return nil
	}
	out := append([]PortRange(nil), intervals...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].From == out[j].From {
			return out[i].To < out[j].To
		}
		return out[i].From < out[j].From
	})
	merged := make([]PortRange, 0, len(out))
	for _, r := range out {
		if len(merged) == 0 || r.From > merged[len(merged)-1].To+1 {
			merged = append(merged, r)
			continue
		}
		if r.To > merged[len(merged)-1].To {
			merged[len(merged)-1].To = r.To
		}
	}
	return merged
}

func intervalsHaveAllowedPort(allowed, denied []PortRange) bool {
	allowed = mergeIntervals(allowed)
	denied = mergeIntervals(denied)
	for _, a := range allowed {
		cursor := a.From
		for _, d := range denied {
			if d.To < cursor {
				continue
			}
			if d.From > a.To {
				break
			}
			if d.From > cursor {
				return true
			}
			if d.To+1 > cursor {
				cursor = d.To + 1
			}
			if cursor > a.To {
				break
			}
		}
		if cursor <= a.To {
			return true
		}
	}
	return false
}

// HostnameAllowed evaluates only hostname host rules (no network fallback).
// Within the host layer deny takes precedence over allow.
func HostnameAllowed(p Policy, host string, port int) bool {
	allowed := false
	for _, r := range p.Network {
		if !RuleMatchesHostPort(r, host, port) {
			continue
		}
		if r.Action == NetworkDeny {
			return false
		}
		if r.Action == NetworkAllow || r.Action == "" {
			allowed = true
		}
	}
	return allowed
}

// HostnameLookupAllowed answers whether a hostname request may proceed to DNS
// resolution for port. Pass UnknownPort (-1) when the port is not yet known; it
// reports whether any concrete port would allow the hostname.
//
// A hostname deny rule for the requested port always wins. Otherwise a matching
// hostname allow rule allows resolution, and an allow network rule with that
// port also allows resolution so resolved addresses can be checked against the
// network layer.
func HostnameLookupAllowed(p Policy, host string, port int) bool {
	if port != UnknownPort {
		hostAllowed := false
		for _, r := range p.Network {
			if !RuleMatchesHostPort(r, host, port) {
				continue
			}
			if r.Action == NetworkDeny {
				return false
			}
			if r.Action == NetworkAllow || r.Action == "" {
				hostAllowed = true
			}
		}
		if hostAllowed {
			return true
		}
		for _, r := range p.Network {
			if r.CIDR != "" && r.ContainsPort(port) && (r.Action == NetworkAllow || r.Action == "") {
				return true
			}
		}
		return false
	}
	allowed := []PortRange{}
	denied := []PortRange{}
	for _, r := range p.Network {
		if r.Host != "" && ruleMatchesHostname(r, host) {
			if r.Action == NetworkDeny {
				denied = append(denied, r.PortIntervals()...)
				continue
			}
			if r.Action == NetworkAllow || r.Action == "" {
				allowed = append(allowed, r.PortIntervals()...)
			}
			continue
		}
		if r.CIDR != "" && (r.Action == NetworkAllow || r.Action == "") {
			allowed = append(allowed, r.PortIntervals()...)
		}
	}
	return intervalsHaveAllowedPort(allowed, denied)
}

// HostnameAllowRuleAnyPort reports whether a hostname allow rule matches host.
func HostnameAllowRuleAnyPort(p Policy, host string) bool {
	for _, r := range p.Network {
		if r.Host != "" && ruleMatchesHostname(r, host) && (r.Action == NetworkAllow || r.Action == "") {
			return true
		}
	}
	return false
}

// NetworkAllowCoversAddressAnyPort reports whether an allow network rule
// contains addr on any port.
func NetworkAllowCoversAddressAnyPort(p Policy, addr netip.Addr) bool {
	for _, r := range p.Network {
		if r.CIDR == "" || (r.Action != NetworkAllow && r.Action != "") {
			continue
		}
		p, err := netip.ParsePrefix(r.CIDR)
		if err == nil && addr.Is4() && p.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

// DestinationDecision evaluates destination policy with this precedence:
//  1. Host rules (hostname, wildcard, exact IPv4) override every network rule.
//  2. Within hosts, any matching deny beats every matching allow.
//  3. Otherwise network CIDR rules apply, with deny beating allow.
//  4. Unmatched destinations are denied.
//
// hostname may be empty for literal-IP destinations; addr may be invalid when
// only a hostname has been checked before DNS resolution.
func DestinationDecision(p Policy, hostname string, addr netip.Addr, port int) (string, bool) {
	if addr.IsValid() {
		addr = addr.Unmap()
	}
	var hostAllowID, hostDenyID string
	for _, r := range p.Network {
		if r.Host == "" {
			continue
		}
		matched := false
		if hostname != "" && RuleMatchesHostPort(r, hostname, port) {
			matched = true
		}
		if addr.IsValid() && RuleMatchesAddressPort(r, addr, port) {
			matched = true
		}
		if !matched {
			continue
		}
		if r.Action == NetworkDeny {
			if hostDenyID == "" {
				hostDenyID = r.ID
			}
			continue
		}
		if r.Action == NetworkAllow || r.Action == "" {
			if hostAllowID == "" {
				hostAllowID = r.ID
			}
		}
	}
	if hostDenyID != "" {
		return hostDenyID, false
	}
	if hostAllowID != "" {
		return hostAllowID, true
	}

	if !addr.IsValid() || !addr.Is4() {
		return "", false
	}
	var netAllowID, netDenyID string
	for _, r := range p.Network {
		if r.CIDR == "" || !RuleMatchesCIDRPort(r, addr, port) {
			continue
		}
		if r.Action == NetworkDeny {
			if netDenyID == "" {
				netDenyID = r.ID
			}
			continue
		}
		if r.Action == NetworkAllow || r.Action == "" {
			if netAllowID == "" {
				netAllowID = r.ID
			}
		}
	}
	if netDenyID != "" {
		return netDenyID, false
	}
	if netAllowID != "" {
		return netAllowID, true
	}
	return "", false
}

func DestinationAllowed(p Policy, hostname string, addr netip.Addr, port int) bool {
	_, ok := DestinationDecision(p, hostname, addr, port)
	return ok
}

// AddNetworkRule appends one rule unless an equivalent canonical rule exists.
func AddNetworkRule(p *Policy, r NetworkRule) (Policy, bool, error) {
	nr, err := NormalizeNetworkRule(r)
	if err != nil {
		return *p, false, err
	}
	candidate := p.Clone()
	for _, existing := range candidate.Network {
		if existing.semanticKey() == nr.semanticKey() {
			return *p, false, nil
		}
	}
	candidate.Network = append(candidate.Network, nr)
	out, err := Normalize(candidate)
	if err != nil {
		return *p, false, err
	}
	out.Generation = p.Generation + 1
	return out, true, nil
}

// UpdateNetworkRule replaces the rule identified by id. It returns changed=false
// when the normalized rule is identical to the existing rule.
func UpdateNetworkRule(p *Policy, id string, r NetworkRule) (Policy, bool, error) {
	nr, err := NormalizeNetworkRule(r)
	if err != nil {
		return *p, false, err
	}
	idx := -1
	for i, existing := range p.Network {
		if existing.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return *p, false, fmt.Errorf("network rule %q not found", id)
	}
	if p.Network[idx].semanticKey() == nr.semanticKey() {
		return *p, false, nil
	}
	candidate := p.Clone()
	candidate.Network[idx] = nr
	out, err := Normalize(candidate)
	if err != nil {
		return *p, false, err
	}
	out.Generation = p.Generation + 1
	return out, true, nil
}

func RemoveNetworkRule(p *Policy, id string) (Policy, bool, error) {
	out := p.Clone()
	found := false
	kept := out.Network[:0]
	for _, r := range out.Network {
		if r.ID == id {
			found = true
			continue
		}
		kept = append(kept, r)
	}
	if !found {
		return *p, false, fmt.Errorf("network rule %q not found", id)
	}
	out.Network = kept
	out.Generation = p.Generation + 1
	return out, true, nil
}

// AddPortForward appends one forward unless an equivalent canonical forward exists.
func AddPortForward(p *Policy, f PortForward) (Policy, bool, error) {
	nf, err := NormalizePortForward(f)
	if err != nil {
		return *p, false, err
	}
	candidate := p.Clone()
	for _, existing := range candidate.PortForwards {
		if existing.HostPort == nf.HostPort {
			if existing.semanticKey() == nf.semanticKey() {
				return *p, false, nil
			}
			return *p, false, fmt.Errorf("host port %d is already forwarded", nf.HostPort)
		}
	}
	candidate.PortForwards = append(candidate.PortForwards, nf)
	out, err := Normalize(candidate)
	if err != nil {
		return *p, false, err
	}
	out.Generation = p.Generation + 1
	return out, true, nil
}

// UpdatePortForward replaces the forward identified by id.
func UpdatePortForward(p *Policy, id string, f PortForward) (Policy, bool, error) {
	nf, err := NormalizePortForward(f)
	if err != nil {
		return *p, false, err
	}
	idx := -1
	for i, existing := range p.PortForwards {
		if existing.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return *p, false, fmt.Errorf("port forward %q not found", id)
	}
	if p.PortForwards[idx].semanticKey() == nf.semanticKey() {
		return *p, false, nil
	}
	for i, existing := range p.PortForwards {
		if i != idx && existing.HostPort == nf.HostPort {
			return *p, false, fmt.Errorf("host port %d is already forwarded", nf.HostPort)
		}
	}
	candidate := p.Clone()
	candidate.PortForwards[idx] = nf
	out, err := Normalize(candidate)
	if err != nil {
		return *p, false, err
	}
	out.Generation = p.Generation + 1
	return out, true, nil
}

// RemovePortForward removes one forward by ID.
func RemovePortForward(p *Policy, id string) (Policy, bool, error) {
	out := p.Clone()
	found := false
	kept := out.PortForwards[:0]
	for _, f := range out.PortForwards {
		if f.ID == id {
			found = true
			continue
		}
		kept = append(kept, f)
	}
	if !found {
		return *p, false, fmt.Errorf("port forward %q not found", id)
	}
	out.PortForwards = kept
	out.Generation = p.Generation + 1
	return out, true, nil
}

func AddShare(p *Policy, s Share) (Policy, error) {
	if len(p.Shares) >= MaxShares {
		return *p, fmt.Errorf("share limit reached (%d)", MaxShares)
	}
	ns, err := NormalizeShare(s)
	if err != nil {
		return *p, err
	}
	canon, err := ValidateNewShareSource(ns.Source)
	if err != nil {
		return *p, err
	}
	ns.Source = canon
	ns.ID = "fs-" + shortHash(ns.Name+"\x00"+ns.Source)
	for _, ex := range p.Shares {
		if ex.Name == ns.Name {
			return *p, fmt.Errorf("share name %q already exists", ns.Name)
		}
		if ex.Source == ns.Source {
			return *p, fmt.Errorf("source %q is already shared as %q", ns.Source, ex.Name)
		}
	}
	out := p.Clone()
	out.Shares = append(out.Shares, ns)
	out, err = Normalize(out)
	if err != nil {
		return *p, err
	}
	out.Generation = p.Generation + 1
	return out, nil
}

func RemoveShare(p *Policy, name string) (Policy, error) {
	out := p.Clone()
	found := false
	kept := make([]Share, 0, len(out.Shares))
	for _, s := range out.Shares {
		if s.Name == name {
			found = true
			continue
		}
		kept = append(kept, s)
	}
	if !found {
		return *p, fmt.Errorf("share %q not found", name)
	}
	out.Shares = kept
	out.Generation = p.Generation + 1
	return out, nil
}

func SetShareMode(p *Policy, name string, mode Mode) (Policy, error) {
	if mode != RO && mode != RW {
		return *p, fmt.Errorf("invalid share mode %q", mode)
	}
	out := p.Clone()
	found := false
	for i := range out.Shares {
		if out.Shares[i].Name == name {
			if out.Shares[i].Mode == mode {
				return *p, fmt.Errorf("share %q is already %s", name, mode)
			}
			out.Shares[i].Mode = mode
			found = true
		}
	}
	if !found {
		return *p, fmt.Errorf("share %q not found", name)
	}
	out.Generation = p.Generation + 1
	return out, nil
}

func AddUSBRule(p *Policy, r USBRule) (Policy, bool, error) {
	nr, err := NormalizeUSBRule(r)
	if err != nil {
		return *p, false, err
	}
	for _, ex := range p.USB {
		if ex.semanticKey() == nr.semanticKey() {
			return *p, false, nil
		}
	}
	if len(p.USB) >= MaxUSBRules {
		return *p, false, fmt.Errorf("USB rule limit reached (%d)", MaxUSBRules)
	}
	out := p.Clone()
	out.USB = append(out.USB, nr)
	out, err = Normalize(out)
	if err != nil {
		return *p, false, err
	}
	out.Generation = p.Generation + 1
	return out, true, nil
}

// RemoveUSBRulesMatching removes every rule that can match the selector.
// Empty selector fields are not constraints. A selector must carry vendor and
// product plus serial or port.
func RemoveUSBRulesMatching(p *Policy, sel USBRule) (Policy, []USBRule, error) {
	sel.Vendor = strings.ToLower(strings.TrimSpace(sel.Vendor))
	sel.Product = strings.ToLower(strings.TrimSpace(sel.Product))
	if !hex4Re.MatchString(sel.Vendor) || !hex4Re.MatchString(sel.Product) || (sel.Serial == "" && sel.Port == "") {
		return *p, nil, errors.New("USB selector needs vendor, product, and serial or port")
	}
	out := p.Clone()
	kept := make([]USBRule, 0, len(out.USB))
	removed := []USBRule{}
	for _, r := range out.USB {
		if usbRuleMatchesSelector(r, sel) {
			removed = append(removed, r)
			continue
		}
		kept = append(kept, r)
	}
	if len(removed) == 0 {
		return *p, nil, errors.New("no USB rule matches the selected device")
	}
	out.USB = kept
	out.Generation = p.Generation + 1
	return out, removed, nil
}

func usbRuleMatchesSelector(r, sel USBRule) bool {
	if !strings.EqualFold(r.Vendor, sel.Vendor) || !strings.EqualFold(r.Product, sel.Product) {
		return false
	}
	// Every rule constraint must match the selected device/selector.
	if r.Serial != "" && (sel.Serial == "" || r.Serial != sel.Serial) {
		return false
	}
	if r.Port != "" && r.Port != sel.Port {
		return false
	}
	return true
}

// USBRuleMatchesDevice reports whether all specified fields of r match device.
func USBRuleMatchesDevice(r USBRule, vendor, product, serial, port string) bool {
	if !strings.EqualFold(r.Vendor, vendor) || !strings.EqualFold(r.Product, product) {
		return false
	}
	if r.Serial != "" && r.Serial != serial {
		return false
	}
	if r.Port != "" && r.Port != port {
		return false
	}
	return true
}

func USBExactRule(vendor, product, serial, port string) USBRule {
	if serial != "" {
		return USBRule{Vendor: vendor, Product: product, Serial: serial}
	}
	return USBRule{Vendor: vendor, Product: product, Port: port}
}

// ValidateAll checks normalized invariants and limits.
func ValidateAll(p Policy) error {
	if p.Version != PolicyVersion {
		return fmt.Errorf("unsupported policy version %d", p.Version)
	}
	if p.Generation == 0 {
		return errors.New("policy generation must be positive")
	}
	if len(p.Shares) > MaxShares || len(p.Network) > MaxNetRules || len(p.USB) > MaxUSBRules || len(p.PortForwards) > MaxPortForwards {
		return errors.New("policy exceeds limits")
	}
	names := map[string]bool{}
	for _, s := range p.Shares {
		validSource := IsCWDSource(s.Source) || filepath.IsAbs(s.Source)
		if !shareNameRe.MatchString(s.Name) || (s.Mode != RO && s.Mode != RW) || !validSource {
			return fmt.Errorf("invalid share %q", s.Name)
		}
		if names[s.Name] {
			return fmt.Errorf("duplicate share %q", s.Name)
		}
		names[s.Name] = true
	}
	for _, r := range p.Network {
		if (r.Host == "") == (r.CIDR == "") {
			return errors.New("invalid network rule")
		}
		for _, port := range r.Ports {
			if port < FullPortFirst || port > FullPortLast {
				return fmt.Errorf("invalid network port %d", port)
			}
		}
		for _, pr := range r.PortRanges {
			if pr.From < FullPortFirst || pr.To > FullPortLast || pr.From > pr.To {
				return fmt.Errorf("invalid network port range %d-%d", pr.From, pr.To)
			}
		}
	}
	for _, r := range p.USB {
		if !hex4Re.MatchString(r.Vendor) || !hex4Re.MatchString(r.Product) || (r.Serial == "" && r.Port == "") {
			return errors.New("invalid USB rule")
		}
	}
	hostPorts := map[int]bool{}
	for _, f := range p.PortForwards {
		if _, err := NormalizePortForward(f); err != nil {
			return errors.New("invalid port forward: " + err.Error())
		}
		if hostPorts[f.HostPort] {
			return errors.New("duplicate forwarded host port")
		}
		hostPorts[f.HostPort] = true
	}
	return nil
}
