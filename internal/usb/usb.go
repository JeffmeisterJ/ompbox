package usb

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"omp-sandbox/internal/policy"
)

const DefaultSysfsRoot = "/sys/bus/usb/devices"

type Device struct {
	Port         string
	Bus          int
	Dev          int
	Vendor       string
	Product      string
	Serial       string
	ProductName  string
	Manufacturer string
	HID          bool
	Storage      bool
	Mounted      bool
	DevicePath   string
}

// Scan reads non-hub USB devices directly from sysfs. It does not use udev,
// systemd, D-Bus, or host commands.
func Scan(root string) ([]Device, error) {
	if root == "" {
		root = DefaultSysfsRoot
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Device{}, nil
		}
		return nil, err
	}
	mounts := readMounts()
	devices := make([]Device, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if strings.Contains(name, ":") || strings.HasPrefix(name, "usb") || !looksLikePort(name) {
			continue
		}
		dir := filepath.Join(root, name)
		vendor, ok1 := readTrim(filepath.Join(dir, "idVendor"))
		product, ok2 := readTrim(filepath.Join(dir, "idProduct"))
		busstr, ok3 := readTrim(filepath.Join(dir, "busnum"))
		devstr, ok4 := readTrim(filepath.Join(dir, "devnum"))
		if !ok1 || !ok2 || !ok3 || !ok4 {
			continue
		}
		vendor = strings.ToLower(vendor)
		product = strings.ToLower(product)
		if !isHex4(vendor) || !isHex4(product) {
			continue
		}
		bus, err1 := strconv.Atoi(busstr)
		dev, err2 := strconv.Atoi(devstr)
		if err1 != nil || err2 != nil || bus <= 0 || dev <= 0 {
			continue
		}
		serial, _ := readTrim(filepath.Join(dir, "serial"))
		pname, _ := readTrim(filepath.Join(dir, "product"))
		mfn, _ := readTrim(filepath.Join(dir, "manufacturer"))
		hid, storage, mounted := inspectClass(dir, mounts)
		devices = append(devices, Device{
			Port:         name,
			Bus:          bus,
			Dev:          dev,
			Vendor:       vendor,
			Product:      product,
			Serial:       serial,
			ProductName:  pname,
			Manufacturer: mfn,
			HID:          hid,
			Storage:      storage,
			Mounted:      mounted,
			DevicePath:   fmt.Sprintf("/dev/bus/usb/%03d/%03d", bus, dev),
		})
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].Port < devices[j].Port })
	return devices, nil
}

func looksLikePort(s string) bool {
	i := strings.IndexByte(s, '-')
	if i <= 0 || i == len(s)-1 {
		return false
	}
	return allDigits(s[:i]) && portTailDigits(s[i+1:])
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func portTailDigits(s string) bool {
	for _, seg := range strings.Split(s, ".") {
		if !allDigits(seg) {
			return false
		}
	}
	return true
}

func isHex4(s string) bool {
	if len(s) != 4 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func readTrim(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	s := strings.TrimSpace(string(b))
	if len(s) > 512 {
		s = s[:512]
	}
	return s, true
}

type mountSet struct {
	sources []string
}

func readMounts() mountSet {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return mountSet{}
	}
	defer f.Close()
	var m mountSet
	sc := bufio.NewScanner(io.LimitReader(f, 4<<20))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && strings.HasPrefix(fields[0], "/dev/") {
			m.sources = append(m.sources, fields[0])
		}
	}
	return m
}

func (m mountSet) mountedBlock(name string) bool {
	if name == "" {
		return false
	}
	prefix := "/dev/" + name
	for _, src := range m.sources {
		if src == prefix || strings.HasPrefix(src, prefix) {
			return true
		}
	}
	return false
}

func inspectClass(dir string, mounts mountSet) (hid, storage, mounted bool) {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		real = dir
	}
	entries, err := os.ReadDir(real)
	if err == nil {
		for _, e := range entries {
			name := e.Name()
			if !strings.Contains(name, ":") {
				continue
			}
			class, ok := readTrim(filepath.Join(real, name, "bInterfaceClass"))
			if !ok {
				continue
			}
			switch strings.ToLower(class) {
			case "03":
				hid = true
			case "08":
				storage = true
			}
		}
	}
	// Walk the resolved device tree to find block devices and mounted storage.
	_ = filepath.WalkDir(real, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if d.Name() == "block" {
			children, err := os.ReadDir(path)
			if err == nil {
				for _, ch := range children {
					storage = true
					if mounts.mountedBlock(ch.Name()) {
						mounted = true
					}
				}
			}
			return filepath.SkipDir
		}
		// Sysfs is deep under host/target; stop at a reasonable depth by
		// skipping symlinks (WalkDir does not follow them) and unrelated trees.
		return nil
	})
	return hid, storage, mounted
}

// Matching describes how a rule evaluates against currently attached devices.
type Matching struct {
	Rule      policy.USBRule
	Devices   []Device
	Ambiguous bool
}

func MatchRules(rules []policy.USBRule, devices []Device) []Matching {
	out := make([]Matching, len(rules))
	for i, r := range rules {
		m := Matching{Rule: r}
		for _, d := range devices {
			if policy.USBRuleMatchesDevice(r, d.Vendor, d.Product, d.Serial, d.Port) {
				m.Devices = append(m.Devices, d)
			}
		}
		m.Ambiguous = len(m.Devices) > 1
		out[i] = m
	}
	return out
}

// ExactRule derives the preferred exact rule for a present device.
func ExactRule(d Device) policy.USBRule {
	if d.Serial != "" {
		return policy.USBRule{Vendor: d.Vendor, Product: d.Product, Serial: d.Serial}
	}
	return policy.USBRule{Vendor: d.Vendor, Product: d.Product, Port: d.Port}
}

func Selector(d Device) policy.USBRule {
	return policy.USBRule{Vendor: d.Vendor, Product: d.Product, Serial: d.Serial, Port: d.Port}
}
