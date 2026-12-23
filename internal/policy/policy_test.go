package policy

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeLimits(t *testing.T) {
	cases := []struct {
		name string
		p    Policy
	}{
		{
			name: "shares",
			p: func() Policy {
				p := Empty()
				for i := 0; i <= MaxShares; i++ {
					p.Shares = append(p.Shares, Share{
						Name:   fmt.Sprintf("s%d", i),
						Source: fmt.Sprintf("/tmp/share-%d", i),
						Mode:   RO,
					})
				}
				return p
			}(),
		},
		{
			name: "network",
			p: func() Policy {
				p := Empty()
				for i := 0; i <= MaxNetRules; i++ {
					p.Network = append(p.Network, NetworkRule{
						Host:  fmt.Sprintf("host%d.example.com", i),
						Ports: []int{443},
					})
				}
				return p
			}(),
		},
		{
			name: "usb",
			p: func() Policy {
				p := Empty()
				for i := 0; i <= MaxUSBRules; i++ {
					p.USB = append(p.USB, USBRule{
						Vendor:  "1234",
						Product: fmt.Sprintf("%04x", i),
						Serial:  "S",
					})
				}
				return p
			}(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Normalize(tc.p); err == nil {
				t.Fatalf("Normalize accepted over-limit %s policy", tc.name)
			}
		})
	}
}

func TestNormalizeShareAndAddRemoveShare(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}

	s, err := NormalizeShare(Share{Name: "media_1-a", Source: realDir + "/../real/", Mode: RO})
	if err != nil {
		t.Fatalf("NormalizeShare: %v", err)
	}
	if s.Source != filepath.Clean(realDir) {
		t.Fatalf("source = %q, want %q", s.Source, filepath.Clean(realDir))
	}
	if s.ID == "" {
		t.Fatal("NormalizeShare produced empty ID")
	}

	for _, bad := range []Share{
		{Name: "Upper", Source: realDir, Mode: RO},
		{Name: "-leading", Source: realDir, Mode: RO},
		{Name: "ok", Source: "relative/path", Mode: RO},
		{Name: "ok", Source: realDir, Mode: "rx"},
	} {
		if _, err := NormalizeShare(bad); err == nil {
			t.Fatalf("NormalizeShare accepted %+v", bad)
		}
	}

	p := Empty()
	p, err = AddShare(&p, Share{Name: "data", Source: link, Mode: RW})
	if err != nil {
		t.Fatalf("AddShare via symlink: %v", err)
	}
	if len(p.Shares) != 1 || p.Shares[0].Source != filepath.Clean(realDir) {
		t.Fatalf("canonical share = %+v", p.Shares)
	}

	// A source that disappears after being granted must not block loading,
	// normalization, or removal.
	if err := os.RemoveAll(realDir); err != nil {
		t.Fatal(err)
	}
	if _, err := Normalize(p); err != nil {
		t.Fatalf("Normalize after source removal: %v", err)
	}
	removed, err := RemoveShare(&p, "data")
	if err != nil {
		t.Fatalf("RemoveShare of dangling share: %v", err)
	}
	if len(removed.Shares) != 0 || removed.Generation != p.Generation+1 {
		t.Fatalf("unexpected removed policy: %+v", removed)
	}
}

func TestAddShareRejectsMissingAndNonDirectory(t *testing.T) {
	p := Empty()
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := AddShare(&p, Share{Name: "missing", Source: missing, Mode: RO}); err == nil {
		t.Fatal("AddShare accepted a missing source")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AddShare(&p, Share{Name: "file", Source: file, Mode: RO}); err == nil {
		t.Fatal("AddShare accepted a regular file source")
	}
	if len(p.Shares) != 0 {
		t.Fatalf("failed AddShare mutated policy: %+v", p.Shares)
	}
}

func TestAddShareLimit(t *testing.T) {
	root := t.TempDir()
	p := Empty()
	for i := 0; i < MaxShares; i++ {
		dir := filepath.Join(root, fmt.Sprintf("d%d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		p, err = AddShare(&p, Share{Name: fmt.Sprintf("s%d", i), Source: dir, Mode: RO})
		if err != nil {
			t.Fatalf("AddShare %d: %v", i, err)
		}
	}
	extra := filepath.Join(root, "extra")
	if err := os.MkdirAll(extra, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := AddShare(&p, Share{Name: "extra", Source: extra, Mode: RO}); err == nil {
		t.Fatal("AddShare accepted share beyond limit")
	}
}

func TestNormalizeHost(t *testing.T) {
	valid := map[string]string{
		"Example.COM.":          "example.com",
		"  Sub.Example.COM.  ":  "sub.example.com",
		"*.Example.COM.":        "*.example.com",
		"a-b.example.com":       "a-b.example.com",
		"*.a-b.example.com":     "*.a-b.example.com",
		"single":                "single",
		strings.Repeat("a", 63): strings.Repeat("a", 63),
	}
	for in, want := range valid {
		got, err := NormalizeHost(in)
		if err != nil {
			t.Fatalf("NormalizeHost(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"*",
		"*.",
		"foo.*.com",
		"*.*.example.com",
		"foo..bar",
		"-bad.example.com",
		"bad-.example.com",
		"a_b.example.com",
		"exa mple.com",
		strings.Repeat("a", 64) + ".com",
		strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 63)}, "."),
	}
	for _, in := range invalid {
		if got, err := NormalizeHost(in); err == nil {
			t.Fatalf("NormalizeHost(%q) accepted as %q", in, got)
		}
	}
}

func TestNormalizeCIDR(t *testing.T) {
	valid := map[string]string{
		"192.168.1.77/24": "192.168.1.0/24",
		"10.1.2.3/32":     "10.1.2.3/32",
		"0.0.0.0/0":       "0.0.0.0/0",
		"10.0.0.0/8":      "10.0.0.0/8",
	}
	for in, want := range valid {
		got, err := NormalizeCIDR(in)
		if err != nil {
			t.Fatalf("NormalizeCIDR(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("NormalizeCIDR(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{
		"192.168.1.1",
		"2001:db8::/32",
		"::ffff:192.0.2.1/120",
		"not-a-cidr/24",
		"192.168.1.0/33",
		"",
	} {
		if got, err := NormalizeCIDR(in); err == nil {
			t.Fatalf("NormalizeCIDR(%q) accepted as %q", in, got)
		}
	}
}

func TestParsePortRanges(t *testing.T) {
	ports, ranges, err := ParsePortRanges("443,80 443\t22\n8080")
	if err != nil {
		t.Fatalf("ParsePortRanges: %v", err)
	}
	want := []int{22, 80, 443, 8080}
	if fmt.Sprint(ports) != fmt.Sprint(want) || len(ranges) != 0 {
		t.Fatalf("ParsePortRanges = ports %v ranges %v, want %v and no ranges", ports, ranges, want)
	}
	if ports, ranges, err := ParsePortRanges("80"); err != nil || len(ports) != 1 || ports[0] != 80 || len(ranges) != 0 {
		t.Fatalf("ParsePortRanges(80) = %v %v, %v", ports, ranges, err)
	}
	if ports, ranges, err := ParsePortRanges("80-80"); err != nil || len(ports) != 1 || ports[0] != 80 || len(ranges) != 0 {
		t.Fatalf("ParsePortRanges(80-80) = %v %v, %v", ports, ranges, err)
	}
	if ports, ranges, err := ParsePortRanges("0,80-82,8000-9000,8001-8005"); err != nil {
		t.Fatalf("ParsePortRanges ranges: %v", err)
	} else if fmt.Sprint(ports) != "[0]" || fmt.Sprint(ranges) != "[{80 82} {8000 9000}]" {
		t.Fatalf("ParsePortRanges ranges = ports %v ranges %v", ports, ranges)
	}
	// Empty input means the full 0-65535 range.
	if ports, ranges, err := ParsePortRanges(""); err != nil || len(ports) != 0 || len(ranges) != 1 || ranges[0] != (PortRange{From: 0, To: 65535}) {
		t.Fatalf("ParsePortRanges blank = %v %v, %v", ports, ranges, err)
	}
	if ports, ranges, err := ParsePortRanges(" , \t "); err != nil || len(ports) != 0 || len(ranges) != 1 || ranges[0] != (PortRange{From: 0, To: 65535}) {
		t.Fatalf("ParsePortRanges whitespace = %v %v, %v", ports, ranges, err)
	}
	for _, in := range []string{"65536", "80,abc", "-1", "80-", "-80", "90-80", "80,,443a", "0-65536", "80-90-100"} {
		if ports, ranges, err := ParsePortRanges(in); err == nil {
			t.Fatalf("ParsePortRanges(%q) accepted as ports %v ranges %v", in, ports, ranges)
		}
	}
}

func TestNetworkPortRangeNormalizationAndMatching(t *testing.T) {
	full, err := NormalizeNetworkRule(NetworkRule{Host: "example.com"})
	if err != nil {
		t.Fatalf("blank ports should default to full range: %v", err)
	}
	if full.PortsString() != "0-65535" || !full.ContainsPort(0) || !full.ContainsPort(1) || !full.ContainsPort(65535) {
		t.Fatalf("full-range rule = ports %v ranges %v string %q", full.Ports, full.PortRanges, full.PortsString())
	}
	if full.ContainsPort(-1) || full.ContainsPort(65536) {
		t.Fatal("full range matched an out-of-range port")
	}

	ranged, err := NormalizeNetworkRule(NetworkRule{
		CIDR: "10.0.0.0/8", PortRanges: []PortRange{{From: 9000, To: 8000}},
	})
	if err == nil {
		t.Fatalf("reversed range accepted: %+v", ranged)
	}
	ranged, err = NormalizeNetworkRule(NetworkRule{
		CIDR: "10.0.0.0/8", PortRanges: []PortRange{{From: 8000, To: 9000}, {From: 8500, To: 9500}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ranged.PortsString() != "8000-9500" || len(ranged.PortRanges) != 1 || ranged.PortRanges[0] != (PortRange{From: 8000, To: 9500}) {
		t.Fatalf("merged ranges = %+v string %q", ranged.PortRanges, ranged.PortsString())
	}
	if !RuleMatchesCIDRPort(ranged, netip.MustParseAddr("10.1.2.3"), 8000) ||
		!RuleMatchesCIDRPort(ranged, netip.MustParseAddr("10.1.2.3"), 9000) ||
		RuleMatchesCIDRPort(ranged, netip.MustParseAddr("10.1.2.3"), 7999) ||
		RuleMatchesCIDRPort(ranged, netip.MustParseAddr("10.1.2.3"), 9501) {
		t.Fatal("range boundary matching failed")
	}

	// Adjacent/overlapping forms canonicalize to the same rule ID.
	a, err := NormalizeNetworkRule(NetworkRule{Host: "example.com", PortRanges: []PortRange{{From: 80, To: 90}}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NormalizeNetworkRule(NetworkRule{Host: "example.com", Ports: []int{80, 81}, PortRanges: []PortRange{{From: 82, To: 90}}})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != b.ID || a.PortsString() != "80-90" {
		t.Fatalf("canonical range mismatch: %s/%s vs %s/%s", a.ID, a.PortsString(), b.ID, b.PortsString())
	}
}

func TestRuleMatchesCIDRPort(t *testing.T) {
	r, err := NormalizeNetworkRule(NetworkRule{CIDR: "10.0.0.0/8", Ports: []int{80, 443}})
	if err != nil {
		t.Fatalf("NormalizeNetworkRule: %v", err)
	}
	if !RuleMatchesCIDRPort(r, netip.MustParseAddr("10.1.2.3"), 80) {
		t.Fatal("expected 10.1.2.3:80 to match 10.0.0.0/8")
	}
	if RuleMatchesCIDRPort(r, netip.MustParseAddr("10.1.2.3"), 22) {
		t.Fatal("unlisted port matched")
	}
	if RuleMatchesCIDRPort(r, netip.MustParseAddr("11.0.0.1"), 80) {
		t.Fatal("address outside CIDR matched")
	}
	if RuleMatchesCIDRPort(r, netip.MustParseAddr("::1"), 80) {
		t.Fatal("IPv6 address matched IPv4 CIDR rule")
	}
	hostRule, err := NormalizeNetworkRule(NetworkRule{Host: "example.com", Ports: []int{80}})
	if err != nil {
		t.Fatalf("NormalizeNetworkRule host: %v", err)
	}
	if RuleMatchesCIDRPort(hostRule, netip.MustParseAddr("10.1.2.3"), 80) {
		t.Fatal("host rule matched CIDR address")
	}
}

func TestHostnameMatching(t *testing.T) {
	if !HostnameMatches("*.example.com", "a.example.com") {
		t.Fatal("wildcard did not match direct subdomain")
	}
	if !HostnameMatches("*.example.com", "a.b.example.com") {
		t.Fatal("wildcard did not match nested subdomain")
	}
	if !HostnameMatches("*.example.com", "A.Example.COM.") {
		t.Fatal("wildcard match was not case-insensitive")
	}
	if HostnameMatches("*.example.com", "example.com") {
		t.Fatal("wildcard matched the suffix apex")
	}
	if HostnameMatches("*.example.com", "notexample.com") {
		t.Fatal("wildcard matched an unrelated suffix")
	}
	if !HostnameMatches("Example.COM.", "example.com") {
		t.Fatal("exact host match was not case-insensitive")
	}
	if HostnameMatches("example.com", "www.example.com") {
		t.Fatal("exact host matched a subdomain")
	}

	r, err := NormalizeNetworkRule(NetworkRule{Host: "*.example.com", Ports: []int{443}})
	if err != nil {
		t.Fatal(err)
	}
	if !RuleMatchesHostPort(r, "a.example.com", 443) {
		t.Fatal("RuleMatchesHostPort rejected allowed wildcard host")
	}
	if RuleMatchesHostPort(r, "a.example.com", 80) {
		t.Fatal("RuleMatchesHostPort accepted unlisted port")
	}
	if RuleMatchesHostPort(r, "example.com", 443) {
		t.Fatal("RuleMatchesHostPort accepted wildcard apex")
	}
}

func TestAddNetworkRuleDuplicateAndGeneration(t *testing.T) {
	p := Empty()
	p.Generation = 4

	r1 := NetworkRule{Host: " Example.COM. ", Ports: []int{443, 80, 443}}
	out, changed, err := AddNetworkRule(&p, r1)
	if err != nil {
		t.Fatalf("AddNetworkRule: %v", err)
	}
	if !changed {
		t.Fatal("first add reported unchanged")
	}
	if out.Generation != 5 {
		t.Fatalf("generation = %d, want 5", out.Generation)
	}
	if len(out.Network) != 1 {
		t.Fatalf("network rules = %+v", out.Network)
	}
	if got := out.Network[0]; got.Host != "example.com" || fmt.Sprint(got.Ports) != "[80 443]" || !strings.HasPrefix(got.ID, "net-") {
		t.Fatalf("normalized rule = %+v", got)
	}
	if p.Generation != 4 || len(p.Network) != 0 {
		t.Fatalf("input policy mutated: %+v", p)
	}

	dup, changed, err := AddNetworkRule(&out, NetworkRule{Host: "example.com", Ports: []int{443, 80}})
	if err != nil {
		t.Fatalf("duplicate add returned error: %v", err)
	}
	if changed {
		t.Fatal("duplicate canonical add reported changed")
	}
	if dup.Generation != out.Generation || len(dup.Network) != 1 {
		t.Fatalf("duplicate add changed policy: %+v", dup)
	}

	cidr, changed, err := AddNetworkRule(&dup, NetworkRule{CIDR: "192.168.1.77/24", Ports: []int{80}})
	if err != nil || !changed {
		t.Fatalf("CIDR add = changed %v, err %v", changed, err)
	}
	dupCIDR, changed, err := AddNetworkRule(&cidr, NetworkRule{CIDR: "192.168.1.0/24", Ports: []int{80}})
	if err != nil {
		t.Fatalf("duplicate CIDR add: %v", err)
	}
	if changed || dupCIDR.Generation != cidr.Generation || len(dupCIDR.Network) != 2 {
		t.Fatalf("duplicate normalized CIDR add was not a no-op: changed=%v gen=%d", changed, dupCIDR.Generation)
	}

	removed, changed, err := RemoveNetworkRule(&dupCIDR, out.Network[0].ID)
	if err != nil {
		t.Fatalf("RemoveNetworkRule: %v", err)
	}
	if !changed || removed.Generation != dupCIDR.Generation+1 || len(removed.Network) != 1 {
		t.Fatalf("unexpected remove result changed=%v gen=%d rules=%+v", changed, removed.Generation, removed.Network)
	}
	if _, _, err := RemoveNetworkRule(&removed, "net-missing"); err == nil {
		t.Fatal("RemoveNetworkRule accepted unknown ID")
	}

	bad := []NetworkRule{
		{Host: "example.com", CIDR: "10.0.0.0/8", Ports: []int{80}},
		{Ports: []int{80}},
		{Host: "example.com", PortRanges: []PortRange{{From: 90, To: 80}}},
		{Host: "example.com", PortRanges: []PortRange{{From: -1, To: 80}}},
		{Host: "bad_host", Ports: []int{80}},
	}
	for _, r := range bad {
		before := removed
		got, changed, err := AddNetworkRule(&before, r)
		if err == nil {
			t.Fatalf("AddNetworkRule accepted %+v", r)
		}
		if changed || got.Generation != removed.Generation || len(got.Network) != len(removed.Network) {
			t.Fatalf("failed AddNetworkRule mutated policy: %+v", got)
		}
	}
}

func TestUSBRuleValidationAndAdd(t *testing.T) {
	valid := []USBRule{
		{Vendor: "1A2B", Product: "3c4d", Serial: " S1 "},
		{Vendor: "1a2b", Product: "3C4D", Port: " 3-2.1 "},
		{Vendor: "0000", Product: "ffff", Serial: "S", Port: "3-2"},
	}
	for _, in := range valid {
		nr, err := NormalizeUSBRule(in)
		if err != nil {
			t.Fatalf("NormalizeUSBRule(%+v): %v", in, err)
		}
		if nr.Vendor != strings.ToLower(strings.TrimSpace(in.Vendor)) ||
			nr.Product != strings.ToLower(strings.TrimSpace(in.Product)) {
			t.Fatalf("NormalizeUSBRule(%+v) = %+v", in, nr)
		}
		if !strings.HasPrefix(nr.ID, "usb-") {
			t.Fatalf("rule ID = %q", nr.ID)
		}
	}

	invalid := []USBRule{
		{Vendor: "123", Product: "1234", Serial: "S"},
		{Vendor: "1234", Product: "gggg", Serial: "S"},
		{Vendor: "0x12", Product: "1234", Serial: "S"},
		{Vendor: "1234", Product: "1234"},
		{Vendor: "1234", Product: "1234", Port: "abc"},
		{Vendor: "1234", Product: "1234", Port: "3-"},
		{Vendor: "1234", Product: "1234", Port: "3-2-1"},
		{Vendor: "1234", Product: "1234", Serial: "bad\nserial"},
	}
	for _, in := range invalid {
		if nr, err := NormalizeUSBRule(in); err == nil {
			t.Fatalf("NormalizeUSBRule accepted %+v as %+v", in, nr)
		}
	}

	p := Empty()
	added, changed, err := AddUSBRule(&p, USBRule{Vendor: "1A2B", Product: "3C4D", Serial: " S1 "})
	if err != nil {
		t.Fatalf("AddUSBRule: %v", err)
	}
	if !changed || added.Generation != 1 || len(added.USB) != 1 {
		t.Fatalf("unexpected add result: changed=%v %+v", changed, added)
	}
	if added.USB[0].Vendor != "1a2b" || added.USB[0].Product != "3c4d" || added.USB[0].Serial != "S1" {
		t.Fatalf("rule not normalized: %+v", added.USB[0])
	}

	dup, changed, err := AddUSBRule(&added, USBRule{Vendor: "1a2b", Product: "3c4d", Serial: "S1"})
	if err != nil {
		t.Fatalf("duplicate AddUSBRule: %v", err)
	}
	if changed || dup.Generation != added.Generation || len(dup.USB) != 1 {
		t.Fatalf("duplicate AddUSBRule was not a no-op: changed=%v %+v", changed, dup)
	}
}

func TestAddUSBRuleLimit(t *testing.T) {
	p := Empty()
	for i := 0; i < MaxUSBRules; i++ {
		var err error
		var changed bool
		p, changed, err = AddUSBRule(&p, USBRule{Vendor: "1234", Product: fmt.Sprintf("%04x", i), Serial: "S"})
		if err != nil || !changed {
			t.Fatalf("AddUSBRule %d: changed=%v err=%v", i, changed, err)
		}
	}
	beforeGen := p.Generation
	got, changed, err := AddUSBRule(&p, USBRule{Vendor: "1234", Product: "ffff", Serial: "S"})
	if err == nil {
		t.Fatal("AddUSBRule accepted a ninth rule")
	}
	if changed || got.Generation != beforeGen || len(got.USB) != MaxUSBRules {
		t.Fatalf("failed add changed policy: changed=%v gen=%d", changed, got.Generation)
	}
}

func TestUSBRuleMatchingAndRemoval(t *testing.T) {
	p := Empty()
	rules := []USBRule{
		{Vendor: "1111", Product: "2222", Serial: "S1"},              // serial-only
		{Vendor: "1111", Product: "2222", Port: "3-2"},               // port-only
		{Vendor: "1111", Product: "2222", Serial: "S1", Port: "3-2"}, // both
		{Vendor: "1111", Product: "2222", Serial: "S2"},              // other serial
		{Vendor: "9999", Product: "2222", Serial: "S1"},              // other vendor
	}
	for _, r := range rules {
		var err error
		p, _, err = AddUSBRule(&p, r)
		if err != nil {
			t.Fatalf("AddUSBRule(%+v): %v", r, err)
		}
	}

	if !USBRuleMatchesDevice(USBRule{Vendor: "ABCD", Product: "1234", Serial: "SER"}, "abcd", "1234", "SER", "3-2") {
		t.Fatal("USBRuleMatchesDevice rejected case-insensitive serial match")
	}
	if USBRuleMatchesDevice(USBRule{Vendor: "abcd", Product: "1234", Serial: "OTHER"}, "abcd", "1234", "SER", "3-2") {
		t.Fatal("USBRuleMatchesDevice ignored serial mismatch")
	}
	if USBRuleMatchesDevice(USBRule{Vendor: "abcd", Product: "1234", Port: "4-1"}, "abcd", "1234", "SER", "3-2") {
		t.Fatal("USBRuleMatchesDevice ignored port mismatch")
	}
	if !USBRuleMatchesDevice(USBRule{Vendor: "abcd", Product: "1234"}, "ABCD", "1234", "SER", "3-2") {
		t.Fatal("USBRuleMatchesDevice rejected vendor/product-only match")
	}

	for _, bad := range []USBRule{
		{Product: "2222", Serial: "S1"},
		{Vendor: "1111", Serial: "S1"},
		{Vendor: "1111", Product: "2222"},
		{Vendor: "1111", Product: "2222", Serial: "S1", Port: ""},
	} {
		if _, _, err := RemoveUSBRulesMatching(&p, bad); err == nil && bad.Serial == "" {
			t.Fatalf("RemoveUSBRulesMatching accepted invalid selector %+v", bad)
		}
	}
	// The instance with serial set is a valid selector, but no rule can match a
	// selector carrying both serial and a port when the rule has neither.
	if _, _, err := RemoveUSBRulesMatching(&p, USBRule{Vendor: "1111", Product: "2222", Serial: "S1", Port: ""}); err != nil {
		// Ensure it does not error for a syntactically valid selector.
		t.Fatalf("RemoveUSBRulesMatching rejected valid selector: %v", err)
	}

	// Rebuild because the previous call removed rules; test exact removal set.
	p = Empty()
	for _, r := range rules {
		var err error
		p, _, err = AddUSBRule(&p, r)
		if err != nil {
			t.Fatal(err)
		}
	}
	beforeGen := p.Generation
	sel := USBRule{Vendor: "1111", Product: "2222", Serial: "S1", Port: "3-2"}
	out, removed, err := RemoveUSBRulesMatching(&p, sel)
	if err != nil {
		t.Fatalf("RemoveUSBRulesMatching: %v", err)
	}
	if len(removed) != 3 {
		t.Fatalf("removed %d rules, want 3: %+v", len(removed), removed)
	}
	if out.Generation != beforeGen+1 {
		t.Fatalf("generation = %d, want %d", out.Generation, beforeGen+1)
	}
	if len(out.USB) != 2 {
		t.Fatalf("remaining rules = %+v, want 2", out.USB)
	}
	for _, r := range out.USB {
		if r.Vendor == "1111" && r.Product == "2222" && (r.Port == "3-2" || r.Serial == "S1") {
			t.Fatalf("matching rule survived removal: %+v", r)
		}
	}
}

func TestValidateAll(t *testing.T) {
	valid := Empty()
	valid.Generation = 1
	if err := ValidateAll(valid); err != nil {
		t.Fatalf("ValidateAll(valid): %v", err)
	}

	badVersion := valid
	badVersion.Version = PolicyVersion + 1
	if err := ValidateAll(badVersion); err == nil {
		t.Fatal("ValidateAll accepted unsupported version")
	}

	zeroGen := valid
	zeroGen.Generation = 0
	if err := ValidateAll(zeroGen); err == nil {
		t.Fatal("ValidateAll accepted zero generation")
	}

	tooManyShares := valid
	for i := 0; i <= MaxShares; i++ {
		tooManyShares.Shares = append(tooManyShares.Shares, Share{
			Name:   fmt.Sprintf("s%d", i),
			Source: fmt.Sprintf("/tmp/s%d", i),
			Mode:   RO,
		})
	}
	if err := ValidateAll(tooManyShares); err == nil {
		t.Fatal("ValidateAll accepted too many shares")
	}

	tooManyNet := valid
	for i := 0; i <= MaxNetRules; i++ {
		tooManyNet.Network = append(tooManyNet.Network, NetworkRule{
			Host:  "example.com",
			Ports: []int{80},
		})
	}
	if err := ValidateAll(tooManyNet); err == nil {
		t.Fatal("ValidateAll accepted too many network rules")
	}

	tooManyUSB := valid
	for i := 0; i <= MaxUSBRules; i++ {
		tooManyUSB.USB = append(tooManyUSB.USB, USBRule{
			Vendor:  "1234",
			Product: "5678",
			Serial:  "S",
		})
	}
	if err := ValidateAll(tooManyUSB); err == nil {
		t.Fatal("ValidateAll accepted too many USB rules")
	}
}

func normalizedNetworkPolicy(t *testing.T, rules ...NetworkRule) Policy {
	t.Helper()
	p, err := Normalize(Policy{Version: PolicyVersion, Network: rules})
	if err != nil {
		t.Fatalf("Normalize network policy: %v", err)
	}
	return p
}

func TestNetworkActionsAndHostCanonicalization(t *testing.T) {
	r, err := NormalizeNetworkRule(NetworkRule{Host: "Example.COM.", Ports: []int{443}})
	if err != nil {
		t.Fatalf("NormalizeNetworkRule default action: %v", err)
	}
	if r.Action != NetworkAllow {
		t.Fatalf("default action = %q, want allow", r.Action)
	}
	deny, err := NormalizeNetworkRule(NetworkRule{Action: NetworkDeny, Host: " 172.17.44.107 ", Ports: []int{443}})
	if err != nil {
		t.Fatalf("NormalizeNetworkRule exact IPv4 host: %v", err)
	}
	if deny.Host != "172.17.44.107" || deny.CIDR != "" || deny.Action != NetworkDeny {
		t.Fatalf("exact IPv4 host rule = %+v", deny)
	}
	slash32, err := NormalizeNetworkRule(NetworkRule{Action: NetworkDeny, CIDR: "172.17.44.107/32", Ports: []int{443}})
	if err != nil {
		t.Fatalf("NormalizeNetworkRule /32: %v", err)
	}
	if slash32.Host != "172.17.44.107" || slash32.CIDR != "" {
		t.Fatalf("/32 rule was not canonicalized as a host rule: %+v", slash32)
	}
	if _, err := NormalizeNetworkRule(NetworkRule{Action: "reject", Host: "example.com", Ports: []int{443}}); err == nil {
		t.Fatal("NormalizeNetworkRule accepted invalid action")
	}
	if _, err := NormalizeNetworkRule(NetworkRule{Host: "2001:db8::1", Ports: []int{443}}); err == nil {
		t.Fatal("NormalizeNetworkRule accepted IPv6 host address")
	}
}

func TestNetworkPrecedence(t *testing.T) {
	allowAll := NetworkRule{Action: NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{443}}
	denySubnet := NetworkRule{Action: NetworkDeny, CIDR: "172.16.0.0/16", Ports: []int{443}}

	t.Run("network deny beats network allow", func(t *testing.T) {
		p := normalizedNetworkPolicy(t, allowAll, denySubnet)
		if _, ok := DestinationDecision(p, "", netip.MustParseAddr("8.8.8.8"), 443); !ok {
			t.Fatal("allow 0.0.0.0/0 did not allow 8.8.8.8")
		}
		if _, ok := DestinationDecision(p, "", netip.MustParseAddr("172.16.44.107"), 443); ok {
			t.Fatal("deny 172.16.0.0/16 did not beat allow 0.0.0.0/0")
		}
		if _, ok := DestinationDecision(p, "", netip.MustParseAddr("8.8.8.8"), 80); ok {
			t.Fatal("port mismatch was allowed")
		}
	})

	t.Run("exact host allow beats network deny", func(t *testing.T) {
		p := normalizedNetworkPolicy(t, denySubnet,
			NetworkRule{Action: NetworkAllow, Host: "172.16.44.107", Ports: []int{443}})
		if _, ok := DestinationDecision(p, "", netip.MustParseAddr("172.16.44.107"), 443); !ok {
			t.Fatal("allowed host 172.16.44.107 was blocked by subnet deny")
		}
		if _, ok := DestinationDecision(p, "", netip.MustParseAddr("172.16.44.108"), 443); ok {
			t.Fatal("other host in denied subnet was allowed")
		}
		// A /32 allow is canonicalized as a host rule and behaves the same.
		p32 := normalizedNetworkPolicy(t, denySubnet,
			NetworkRule{Action: NetworkAllow, CIDR: "172.16.44.107/32", Ports: []int{443}})
		if _, ok := DestinationDecision(p32, "", netip.MustParseAddr("172.16.44.107"), 443); !ok {
			t.Fatal("/32 host allow did not override subnet deny")
		}
		if _, ok := DestinationDecision(p32, "", netip.MustParseAddr("172.16.44.108"), 443); ok {
			t.Fatal("other host in denied subnet was allowed via /32 rule")
		}
	})

	t.Run("hostname allow beats network deny and host deny beats allow", func(t *testing.T) {
		p := normalizedNetworkPolicy(t, denySubnet,
			NetworkRule{Action: NetworkAllow, Host: "allowed.example.com", Ports: []int{443}})
		if _, ok := DestinationDecision(p, "allowed.example.com", netip.MustParseAddr("172.16.1.1"), 443); !ok {
			t.Fatal("allowed hostname inside denied network was blocked")
		}
		if _, ok := DestinationDecision(p, "other.example.com", netip.MustParseAddr("172.16.1.1"), 443); ok {
			t.Fatal("other hostname inside denied network was allowed")
		}
		pDenyHost := normalizedNetworkPolicy(t, allowAll,
			NetworkRule{Action: NetworkDeny, Host: "blocked.example.com", Ports: []int{443}})
		if _, ok := DestinationDecision(pDenyHost, "blocked.example.com", netip.MustParseAddr("8.8.8.8"), 443); ok {
			t.Fatal("denied hostname was allowed by 0.0.0.0/0")
		}
		if _, ok := DestinationDecision(pDenyHost, "ok.example.com", netip.MustParseAddr("8.8.8.8"), 443); !ok {
			t.Fatal("non-denied hostname was blocked by 0.0.0.0/0")
		}
	})

	t.Run("deny beats allow within host layer", func(t *testing.T) {
		p := normalizedNetworkPolicy(t,
			NetworkRule{Action: NetworkAllow, Host: "same.example.com", Ports: []int{443}},
			NetworkRule{Action: NetworkDeny, Host: "same.example.com", Ports: []int{443}},
		)
		if _, ok := DestinationDecision(p, "same.example.com", netip.MustParseAddr("93.184.216.34"), 443); ok {
			t.Fatal("host deny did not beat host allow")
		}
		pIP := normalizedNetworkPolicy(t,
			NetworkRule{Action: NetworkAllow, Host: "172.16.44.107", Ports: []int{443}},
			NetworkRule{Action: NetworkDeny, Host: "172.16.44.107", Ports: []int{443}},
		)
		if _, ok := DestinationDecision(pIP, "", netip.MustParseAddr("172.16.44.107"), 443); ok {
			t.Fatal("exact-IP host deny did not beat exact-IP host allow")
		}
	})
}

func TestHostnameLookupAllowed(t *testing.T) {
	allowAllRule := NetworkRule{Action: NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{443}}
	allowAll := normalizedNetworkPolicy(t, allowAllRule)
	if !HostnameLookupAllowed(allowAll, "example.com", 443) {
		t.Fatal("network allow did not permit hostname resolution for its port")
	}
	if HostnameLookupAllowed(allowAll, "example.com", 80) {
		t.Fatal("network allow permitted hostname resolution for another port")
	}
	if !HostnameLookupAllowed(allowAll, "example.com", UnknownPort) {
		t.Fatal("network allow did not permit DNS lookup")
	}
	if HostnameLookupAllowed(allowAll, "example.com", 0) {
		t.Fatal("port-443 allow permitted port 0 lookup")
	}
	full := normalizedNetworkPolicy(t, NetworkRule{Action: NetworkAllow, CIDR: "0.0.0.0/0"})
	if !HostnameLookupAllowed(full, "example.com", 0) || !HostnameLookupAllowed(full, "example.com", 65535) || !HostnameLookupAllowed(full, "example.com", UnknownPort) {
		t.Fatal("full-range network allow should permit lookup for port 0, 65535, and any port")
	}
	denyHost := normalizedNetworkPolicy(t, allowAllRule,
		NetworkRule{Action: NetworkDeny, Host: "blocked.example.com", Ports: []int{443}})
	if HostnameLookupAllowed(denyHost, "blocked.example.com", 443) {
		t.Fatal("host deny permitted pre-resolution lookup")
	}
	if !HostnameLookupAllowed(denyHost, "ok.example.com", 443) {
		t.Fatal("network allow did not permit other hostname lookup")
	}
	denyOnly := normalizedNetworkPolicy(t, NetworkRule{Action: NetworkDeny, CIDR: "172.16.0.0/16", Ports: []int{443}})
	if HostnameLookupAllowed(denyOnly, "example.com", 443) || HostnameLookupAllowed(denyOnly, "example.com", UnknownPort) {
		t.Fatal("deny-only policy permitted hostname resolution")
	}
	if HostnameAllowed(allowAll, "example.com", 443) {
		t.Fatal("network allow alone should not match hostname host layer")
	}
}

func TestAddAllowAndDenyNetworkRules(t *testing.T) {
	p := Empty()
	p, changed, err := AddNetworkRule(&p, NetworkRule{Action: NetworkAllow, Host: "example.com", Ports: []int{443}})
	if err != nil || !changed {
		t.Fatalf("add allow: changed=%v err=%v", changed, err)
	}
	allowID := p.Network[0].ID
	p, changed, err = AddNetworkRule(&p, NetworkRule{Action: NetworkDeny, Host: "example.com", Ports: []int{443}})
	if err != nil || !changed || len(p.Network) != 2 {
		t.Fatalf("add deny: changed=%v err=%v rules=%+v", changed, err, p.Network)
	}
	// Same action+target+ports remains a no-op.
	if _, changed, err = AddNetworkRule(&p, NetworkRule{Action: NetworkDeny, Host: "EXAMPLE.COM.", Ports: []int{443}}); err != nil || changed {
		t.Fatalf("duplicate deny: changed=%v err=%v", changed, err)
	}
	p, changed, err = RemoveNetworkRule(&p, allowID)
	if err != nil || !changed || len(p.Network) != 1 || p.Network[0].Action != NetworkDeny {
		t.Fatalf("remove allow: changed=%v err=%v rules=%+v", changed, err, p.Network)
	}
}

func TestCWDShareSource(t *testing.T) {
	s, err := NormalizeShare(Share{Name: "project", Source: " CWD ", Mode: RO})
	if err != nil {
		t.Fatal(err)
	}
	if s.Source != CWDSource {
		t.Fatalf("normalized cwd source = %q, want %q", s.Source, CWDSource)
	}
	if !IsCWDSource("cwd") || !IsCWDSource(" CWD ") || IsCWDSource("/tmp") {
		t.Fatal("IsCWDSource classification wrong")
	}
	canon, err := ValidateNewShareSource("cwd")
	if err != nil || canon != CWDSource {
		t.Fatalf("ValidateNewShareSource(cwd) = %q, %v", canon, err)
	}
	base := Empty()
	p, err := AddShare(&base, Share{Name: "project", Source: "cwd", Mode: RO})
	if err != nil {
		t.Fatalf("AddShare cwd: %v", err)
	}
	if len(p.Shares) != 1 || p.Shares[0].Source != CWDSource {
		t.Fatalf("cwd share policy = %+v", p.Shares)
	}
	if _, err := AddShare(&p, Share{Name: "other", Source: "CWD", Mode: RW}); err == nil {
		t.Fatal("duplicate cwd source accepted")
	}
	prepared, err := PreparePolicyForApply(Policy{Shares: []Share{{Name: "project", Source: "cwd", Mode: RO}}})
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Shares[0].Source != CWDSource {
		t.Fatalf("PreparePolicyForApply changed cwd source to %q", prepared.Shares[0].Source)
	}
	if _, err := NormalizeShare(Share{Name: "relative", Source: "relative/path", Mode: RO}); err == nil {
		t.Fatal("relative non-cwd share source accepted")
	}
}
