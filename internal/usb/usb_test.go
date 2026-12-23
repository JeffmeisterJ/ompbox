package usb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"omp-sandbox/internal/policy"
)

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeDir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestScanSysfsFixture(t *testing.T) {
	root := t.TempDir()

	// Hub and interface entries directly under the sysfs root must be skipped.
	makeDir(t, filepath.Join(root, "usb3"))
	writeFixture(t, filepath.Join(root, "usb3", "idVendor"), "1d6b\n")
	writeFixture(t, filepath.Join(root, "3-2:1.0", "bInterfaceClass"), "03\n")

	// Malformed device missing idVendor must be skipped.
	writeFixture(t, filepath.Join(root, "3-3", "idProduct"), "2222\n")
	writeFixture(t, filepath.Join(root, "3-3", "busnum"), "3\n")
	writeFixture(t, filepath.Join(root, "3-3", "devnum"), "9\n")

	// Malformed device with non-hex ids must be skipped.
	writeFixture(t, filepath.Join(root, "3-4", "idVendor"), "zzzz\n")
	writeFixture(t, filepath.Join(root, "3-4", "idProduct"), "2222\n")
	writeFixture(t, filepath.Join(root, "3-4", "busnum"), "3\n")
	writeFixture(t, filepath.Join(root, "3-4", "devnum"), "10\n")

	// Non-port entry must be skipped.
	makeDir(t, filepath.Join(root, "notaport"))

	// Real HID device at 3-2.
	writeFixture(t, filepath.Join(root, "3-2", "idVendor"), "1A2B\n")
	writeFixture(t, filepath.Join(root, "3-2", "idProduct"), "cdEF\n")
	writeFixture(t, filepath.Join(root, "3-2", "busnum"), "3\n")
	writeFixture(t, filepath.Join(root, "3-2", "devnum"), "7\n")
	writeFixture(t, filepath.Join(root, "3-2", "serial"), "SER123\n")
	writeFixture(t, filepath.Join(root, "3-2", "product"), "Widget\n")
	writeFixture(t, filepath.Join(root, "3-2", "manufacturer"), "Acme\n")
	writeFixture(t, filepath.Join(root, "3-2", "3-2:1.0", "bInterfaceClass"), "03\n")

	// Real storage device at 4-1 without serial.
	writeFixture(t, filepath.Join(root, "4-1", "idVendor"), "0bda\n")
	writeFixture(t, filepath.Join(root, "4-1", "idProduct"), "4512\n")
	writeFixture(t, filepath.Join(root, "4-1", "busnum"), "4\n")
	writeFixture(t, filepath.Join(root, "4-1", "devnum"), "12\n")
	writeFixture(t, filepath.Join(root, "4-1", "product"), "Card Reader\n")
	writeFixture(t, filepath.Join(root, "4-1", "manufacturer"), "Realtek\n")
	writeFixture(t, filepath.Join(root, "4-1", "4-1:1.0", "bInterfaceClass"), "08\n")

	devs, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(devs) != 2 {
		t.Fatalf("Scan returned %d devices, want 2: %+v", len(devs), devs)
	}

	hid := devs[0]
	if hid.Port != "3-2" || hid.Bus != 3 || hid.Dev != 7 {
		t.Fatalf("unexpected HID identity: %+v", hid)
	}
	if hid.Vendor != "1a2b" || hid.Product != "cdef" {
		t.Fatalf("ids not lowercased: %+v", hid)
	}
	if hid.Serial != "SER123" || hid.ProductName != "Widget" || hid.Manufacturer != "Acme" {
		t.Fatalf("unexpected strings: %+v", hid)
	}
	if !hid.HID || hid.Storage || hid.Mounted {
		t.Fatalf("unexpected HID flags: %+v", hid)
	}
	if hid.DevicePath != "/dev/bus/usb/003/007" {
		t.Fatalf("device path = %q", hid.DevicePath)
	}

	storage := devs[1]
	if storage.Port != "4-1" || storage.Bus != 4 || storage.Dev != 12 {
		t.Fatalf("unexpected storage identity: %+v", storage)
	}
	if storage.Vendor != "0bda" || storage.Product != "4512" || storage.Serial != "" {
		t.Fatalf("unexpected storage fields: %+v", storage)
	}
	if storage.ProductName != "Card Reader" || storage.Manufacturer != "Realtek" {
		t.Fatalf("unexpected storage strings: %+v", storage)
	}
	if storage.HID || !storage.Storage || storage.Mounted {
		t.Fatalf("unexpected storage flags: %+v", storage)
	}
	if storage.DevicePath != "/dev/bus/usb/004/012" {
		t.Fatalf("device path = %q", storage.DevicePath)
	}

	// Missing sysfs root is an empty result, not an error.
	empty, err := Scan(filepath.Join(root, "does-not-exist"))
	if err != nil {
		t.Fatalf("Scan(missing): %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("Scan(missing) = %+v", empty)
	}
}

func TestInspectClassBlockAndMounts(t *testing.T) {
	devDir := filepath.Join(t.TempDir(), "4-1")
	writeFixture(t, filepath.Join(devDir, "4-1:1.0", "bInterfaceClass"), "08\n")
	makeDir(t, filepath.Join(devDir, "host6", "target6:0:0", "6:0:0:0", "block", "sdb"))

	hid, storage, mounted := inspectClass(devDir, mountSet{sources: []string{"/dev/sdb1"}})
	if hid || !storage || !mounted {
		t.Fatalf("inspectClass(mounted) = hid %v storage %v mounted %v, want false true true", hid, storage, mounted)
	}

	hid, storage, mounted = inspectClass(devDir, mountSet{})
	if hid || !storage || mounted {
		t.Fatalf("inspectClass(unmounted) = hid %v storage %v mounted %v, want false true false", hid, storage, mounted)
	}

	// A different block device mount must not count as mounting "sdb".
	hid, storage, mounted = inspectClass(devDir, mountSet{sources: []string{"/dev/sdc1"}})
	if hid || !storage || mounted {
		t.Fatalf("inspectClass(other mount) = hid %v storage %v mounted %v, want false true false", hid, storage, mounted)
	}
}

func TestMatchRules(t *testing.T) {
	da := Device{Port: "3-2", Vendor: "1111", Product: "2222", Serial: "SAME"}
	db := Device{Port: "4-1", Vendor: "1111", Product: "2222", Serial: "SAME"}
	dc := Device{Port: "3-9", Vendor: "1111", Product: "2222", Serial: "UNIQ"}
	devices := []Device{da, db, dc}

	rules := []policy.USBRule{
		{ID: "r-ambiguous", Vendor: "1111", Product: "2222", Serial: "SAME"},
		{ID: "r-serial", Vendor: "1111", Product: "2222", Serial: "UNIQ"},
		{ID: "r-port", Vendor: "1111", Product: "2222", Port: "4-1"},
		{ID: "r-none", Vendor: "1111", Product: "2222", Serial: "MISSING"},
	}
	got := MatchRules(rules, devices)
	if len(got) != len(rules) {
		t.Fatalf("MatchRules returned %d results, want %d", len(got), len(rules))
	}

	if !got[0].Ambiguous || len(got[0].Devices) != 2 {
		t.Fatalf("serial SAME rule = %+v, want ambiguous with 2 devices", got[0])
	}
	if got[1].Ambiguous || len(got[1].Devices) != 1 || got[1].Devices[0].Port != "3-9" {
		t.Fatalf("unique serial rule = %+v, want one device at 3-9", got[1])
	}
	if got[2].Ambiguous || len(got[2].Devices) != 1 || got[2].Devices[0].Port != "4-1" {
		t.Fatalf("port rule = %+v, want one device at 4-1", got[2])
	}
	if got[3].Ambiguous || len(got[3].Devices) != 0 {
		t.Fatalf("unmatched rule = %+v, want zero devices", got[3])
	}
}

func TestUSBRuleMatchingAndRemoval(t *testing.T) {
	p := policy.Empty()
	rules := []policy.USBRule{
		{Vendor: "1111", Product: "2222", Serial: "S1"},              // serial-only
		{Vendor: "1111", Product: "2222", Port: "3-2"},               // port-only
		{Vendor: "1111", Product: "2222", Serial: "S1", Port: "3-2"}, // both
		{Vendor: "1111", Product: "2222", Serial: "S2"},              // other serial
		{Vendor: "9999", Product: "2222", Serial: "S1"},              // other vendor
	}
	for _, r := range rules {
		var err error
		p, _, err = policy.AddUSBRule(&p, r)
		if err != nil {
			t.Fatalf("AddUSBRule(%+v): %v", r, err)
		}
	}

	if !policy.USBRuleMatchesDevice(policy.USBRule{Vendor: "ABCD", Product: "1234", Serial: "SER"}, "abcd", "1234", "SER", "3-2") {
		t.Fatal("USBRuleMatchesDevice rejected case-insensitive serial match")
	}
	if policy.USBRuleMatchesDevice(policy.USBRule{Vendor: "abcd", Product: "1234", Serial: "OTHER"}, "abcd", "1234", "SER", "3-2") {
		t.Fatal("USBRuleMatchesDevice ignored serial mismatch")
	}
	if policy.USBRuleMatchesDevice(policy.USBRule{Vendor: "abcd", Product: "1234", Port: "4-1"}, "abcd", "1234", "SER", "3-2") {
		t.Fatal("USBRuleMatchesDevice ignored port mismatch")
	}
	if !policy.USBRuleMatchesDevice(policy.USBRule{Vendor: "abcd", Product: "1234"}, "ABCD", "1234", "SER", "3-2") {
		t.Fatal("USBRuleMatchesDevice rejected vendor/product-only match")
	}

	for _, bad := range []policy.USBRule{
		{Product: "2222", Serial: "S1"},
		{Vendor: "1111", Serial: "S1"},
		{Vendor: "1111", Product: "2222"},
		{Vendor: "zzzz", Product: "2222", Serial: "S1"},
	} {
		got, removed, err := policy.RemoveUSBRulesMatching(&p, bad)
		if err == nil {
			t.Fatalf("RemoveUSBRulesMatching accepted invalid selector %+v", bad)
		}
		if len(removed) != 0 || got.Generation != p.Generation || len(got.USB) != len(p.USB) {
			t.Fatalf("failed RemoveUSBRulesMatching mutated policy: %+v", got)
		}
	}

	beforeGen := p.Generation
	sel := policy.USBRule{Vendor: "1111", Product: "2222", Serial: "S1", Port: "3-2"}
	out, removed, err := policy.RemoveUSBRulesMatching(&p, sel)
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
		if r.Vendor == "1111" && r.Product == "2222" &&
			(r.Serial == "S1" || r.Port == "3-2") {
			t.Fatalf("matching rule survived removal: %+v", r)
		}
	}
}

func TestExactRuleAndSelector(t *testing.T) {
	withSerial := Device{Port: "3-2", Vendor: "1a2b", Product: "3c4d", Serial: "SER"}
	exact := ExactRule(withSerial)
	if exact.Vendor != "1a2b" || exact.Product != "3c4d" || exact.Serial != "SER" || exact.Port != "" {
		t.Fatalf("ExactRule(with serial) = %+v", exact)
	}

	withoutSerial := Device{Port: "3-2", Vendor: "1a2b", Product: "3c4d"}
	exact = ExactRule(withoutSerial)
	if exact.Vendor != "1a2b" || exact.Product != "3c4d" || exact.Serial != "" || exact.Port != "3-2" {
		t.Fatalf("ExactRule(without serial) = %+v", exact)
	}

	sel := Selector(withSerial)
	if sel.Vendor != "1a2b" || sel.Product != "3c4d" || sel.Serial != "SER" || sel.Port != "3-2" {
		t.Fatalf("Selector = %+v", sel)
	}
	if !strings.EqualFold(sel.Vendor, withSerial.Vendor) {
		t.Fatalf("selector vendor mismatch: %+v", sel)
	}
}
