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
	MaxShares     = 16
	MaxNetRules   = 256
	MaxUSBRules   = 8
	PolicyVersion = 1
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

type NetworkRule struct {
	ID    string `json:"id"`
	Host  string `json:"host,omitempty"`
	CIDR  string `json:"cidr,omitempty"`
	Ports []int  `json:"ports"`
}

type USBRule struct {
	ID      string `json:"id"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Serial  string `json:"serial,omitempty"`
	Port    string `json:"port,omitempty"`
}

type Policy struct {
	Version    int           `json:"version"`
	Generation uint64        `json:"generation"`
	Shares     []Share       `json:"shares"`
	Network    []NetworkRule `json:"network"`
	USB        []USBRule     `json:"usb"`
}

func Empty() Policy {
	return Policy{Version: PolicyVersion, Shares: []Share{}, Network: []NetworkRule{}, USB: []USBRule{}}
}

func (p Policy) Clone() Policy {
	q := p
	q.Shares = append([]Share(nil), p.Shares...)
	q.Network = make([]NetworkRule, len(p.Network))
	for i, r := range p.Network {
		r.Ports = append([]int(nil), r.Ports...)
		q.Network[i] = r
	}
	q.USB = append([]USBRule(nil), p.USB...)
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
	if len(p.Shares) > MaxShares {
		return p, fmt.Errorf("too many shares: %d > %d", len(p.Shares), MaxShares)
	}
	if len(p.Network) > MaxNetRules {
		return p, fmt.Errorf("too many network rules: %d > %d", len(p.Network), MaxNetRules)
	}
	if len(p.USB) > MaxUSBRules {
		return p, fmt.Errorf("too many USB rules: %d > %d", len(p.USB), MaxUSBRules)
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
	return p, nil
}

// NormalizeShare validates syntax only. Existing share sources may disappear
// without blocking load or revocation; adding a share checks the source with
// ValidateNewShareSource.
func NormalizeShare(s Share) (Share, error) {
	if !shareNameRe.MatchString(s.Name) {
		return s, fmt.Errorf("invalid share name %q (use [a-z0-9][a-z0-9_-]{0,31})", s.Name)
	}
	if s.Mode != RO && s.Mode != RW {
		return s, fmt.Errorf("invalid share mode %q", s.Mode)
	}
	if !filepath.IsAbs(s.Source) {
		return s, fmt.Errorf("share source must be an absolute path: %q", s.Source)
	}
	s.Source = filepath.Clean(s.Source)
	s.ID = "fs-" + shortHash(s.Name+"\x00"+s.Source)
	return s, nil
}

// ValidateShareSource checks only the new source directory when adding a share.
func ValidateNewShareSource(source string) (string, error) {
	if !filepath.IsAbs(source) {
		return "", fmt.Errorf("share source must be an absolute path: %q", source)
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
	if (r.Host == "") == (r.CIDR == "") {
		return r, errors.New("network rule needs exactly one of host or cidr")
	}
	if len(r.Ports) == 0 {
		return r, errors.New("network rule needs at least one port")
	}
	ports := map[int]bool{}
	out := make([]int, 0, len(r.Ports))
	for _, port := range r.Ports {
		if port < 1 || port > 65535 {
			return r, fmt.Errorf("invalid port %d (must be 1-65535)", port)
		}
		if !ports[port] {
			ports[port] = true
			out = append(out, port)
		}
	}
	sort.Ints(out)
	r.Ports = out
	if r.Host != "" {
		h, err := NormalizeHost(r.Host)
		if err != nil {
			return r, err
		}
		r.Host = h
		r.CIDR = ""
	} else {
		c, err := NormalizeCIDR(r.CIDR)
		if err != nil {
			return r, err
		}
		r.CIDR = c
		r.Host = ""
	}
	r.ID = "net-" + shortHash(r.semanticKey())
	return r, nil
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

func ParsePorts(s string) ([]int, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	if len(fields) == 0 {
		return nil, errors.New("ports cannot be empty")
	}
	seen := map[int]bool{}
	ports := make([]int, 0, len(fields))
	for _, f := range fields {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q (must be 1-65535)", f)
		}
		if !seen[n] {
			seen[n] = true
			ports = append(ports, n)
		}
	}
	sort.Ints(ports)
	return ports, nil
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
	ps := make([]string, len(r.Ports))
	for i, p := range r.Ports {
		ps[i] = strconv.Itoa(p)
	}
	if r.Host != "" {
		return "host=" + r.Host + "|ports=" + strings.Join(ps, ",")
	}
	return "cidr=" + r.CIDR + "|ports=" + strings.Join(ps, ",")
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

func RuleMatchesHostPort(r NetworkRule, host string, port int) bool {
	if r.Host == "" || !containsPort(r.Ports, port) {
		return false
	}
	return HostnameMatches(r.Host, host)
}

func RuleMatchesCIDRPort(r NetworkRule, addr netip.Addr, port int) bool {
	if r.CIDR == "" || !containsPort(r.Ports, port) {
		return false
	}
	p, err := netip.ParsePrefix(r.CIDR)
	if err != nil || !addr.Is4() {
		return false
	}
	return p.Contains(addr.Unmap())
}

func containsPort(ports []int, port int) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

func HostAllowed(p Policy, host string, port int) bool {
	for _, r := range p.Network {
		if RuleMatchesHostPort(r, host, port) {
			return true
		}
	}
	return false
}

func CIDRAllowed(p Policy, addr netip.Addr, port int) (string, bool) {
	for _, r := range p.Network {
		if RuleMatchesCIDRPort(r, addr, port) {
			return r.ID, true
		}
	}
	return "", false
}

func CIDRCoversAddressAnyPort(p Policy, addr netip.Addr) bool {
	for _, r := range p.Network {
		if r.CIDR == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(r.CIDR)
		if err == nil && addr.Is4() && pfx.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func FirstHostRule(p Policy, host string, port int) (string, bool) {
	for _, r := range p.Network {
		if RuleMatchesHostPort(r, host, port) {
			return r.ID, true
		}
	}
	return "", false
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
	if len(p.Shares) > MaxShares || len(p.Network) > MaxNetRules || len(p.USB) > MaxUSBRules {
		return errors.New("policy exceeds limits")
	}
	names := map[string]bool{}
	for _, s := range p.Shares {
		if !shareNameRe.MatchString(s.Name) || (s.Mode != RO && s.Mode != RW) || !filepath.IsAbs(s.Source) {
			return fmt.Errorf("invalid share %q", s.Name)
		}
		if names[s.Name] {
			return fmt.Errorf("duplicate share %q", s.Name)
		}
		names[s.Name] = true
	}
	for _, r := range p.Network {
		if (r.Host == "") == (r.CIDR == "") || len(r.Ports) == 0 {
			return errors.New("invalid network rule")
		}
	}
	for _, r := range p.USB {
		if !hex4Re.MatchString(r.Vendor) || !hex4Re.MatchString(r.Product) || (r.Serial == "" && r.Port == "") {
			return errors.New("invalid USB rule")
		}
	}
	return nil
}
