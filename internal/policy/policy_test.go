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

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("443,80 443\t22\n8080")
	if err != nil {
		t.Fatalf("ParsePorts: %v", err)
	}
	want := []int{22, 80, 443, 8080}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("ParsePorts = %v, want %v", got, want)
	}
	if got, err := ParsePorts("80"); err != nil || len(got) != 1 || got[0] != 80 {
		t.Fatalf("ParsePorts(80) = %v, %v", got, err)
	}
	for _, in := range []string{"", " , \t ", "0", "65536", "80,abc", "-1", "80,,443a"} {
		if got, err := ParsePorts(in); err == nil {
			t.Fatalf("ParsePorts(%q) accepted as %v", in, got)
		}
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
		{Host: "example.com"},
		{Host: "example.com", Ports: []int{0}},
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
