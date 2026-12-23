package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"omp-sandbox/internal/policy"
	"omp-sandbox/internal/protocol"
)

func keyRune(r rune) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}}
}

func testSnapshot() protocol.Snapshot {
	shares := []policy.Share{
		{ID: "fs-a", Name: "work", Source: "/tmp/work", Mode: policy.RW},
	}
	net := []policy.NetworkRule{
		{ID: "net-a", Host: "example.com", Ports: []int{443}},
	}
	usb := []policy.USBRule{
		{ID: "usb-a", Vendor: "1234", Product: "5678", Serial: "SER"},
	}
	pol, err := policy.Normalize(policy.Policy{Version: 1, Generation: 7, Shares: shares, Network: net, USB: usb})
	if err != nil {
		panic(err)
	}
	return protocol.Snapshot{
		Instance:      protocol.InstanceSpec{Name: "test"},
		VMState:       protocol.StateRunning,
		SupervisorPID: 101,
		QemuPID:       202,
		Generation:    7,
		Policy:        pol,
		Items: []protocol.ItemStatus{
			{Kind: "filesystem", ID: pol.Shares[0].ID, Name: "work", Desired: "rw /tmp/work", Actual: "mounted rw /tmp/work", State: "mounted"},
		},
		USBDevices: []protocol.USBDevice{
			{Present: true, Port: "3-1", Vendor: "abcd", Product: "1234", Serial: "HID1", HID: true, Authorized: false, State: "not allowed"},
			{Present: true, Port: "3-2", Vendor: "abcd", Product: "2222", Serial: "PLAIN", Authorized: false, State: "not allowed"},
			{Present: true, Port: "3-3", Vendor: "abcd", Product: "3333", Serial: "STORE1", Storage: true, Mounted: true, Authorized: false, State: "not allowed"},
			{Present: false, PresentRule: true, Port: "", RuleID: pol.USB[0].ID, Vendor: "1234", Product: "5678", Serial: "SER", Authorized: true, State: "allowed, absent"},
		},
		Reconciled: true,
	}
}

func newTestPolicyModel(snap *protocol.Snapshot) *policyModel {
	m := newPolicyModel("/tmp/data", "/tmp/run", "test", true)
	m.width, m.height = 80, 24
	if snap != nil {
		m.applySnapshot(*snap)
	}
	return m
}

func visibleLines(view string) []string {
	var out []string
	for _, line := range strings.Split(stripANSI(view), "\n") {
		out = append(out, strings.TrimRight(line, " "))
	}
	return out
}

func TestConfirmationsDefaultNoAndEnterCancels(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	// Share removal confirmation.
	m.handleKey(keyRune('d'))
	if m.confirm == nil || m.confirm.kind != confirmShareRemove {
		t.Fatalf("d did not open share removal confirmation: %#v", m.confirm)
	}
	if m.confirm.yes {
		t.Fatal("confirmation defaulted to Yes")
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.confirm != nil {
		t.Fatal("Enter on default No did not cancel")
	}
	if m.busy["fs"] {
		t.Fatal("cancelled confirmation started a mutation")
	}

	// Explicit y marks yes and executes.
	m.handleKey(keyRune('d'))
	m.handleKey(keyRune('y'))
	if m.confirm != nil || !m.busy["fs"] {
		t.Fatalf("confirmed remove: confirm=%#v busy=%v", m.confirm, m.busy["fs"])
	}
}

func TestTabsAndResizeLayout(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	for _, tc := range []struct {
		key  rune
		tab  int
		text string
	}{
		{'2', 1, "Network"},
		{'3', 2, "USB"},
		{'4', 3, "Status"},
		{'1', 0, "Filesystem"},
	} {
		m.handleKey(keyRune(tc.key))
		if m.tab != tc.tab {
			t.Fatalf("key %q -> tab %d, want %d", tc.key, m.tab, tc.tab)
		}
		view := stripANSI(m.View())
		if !strings.Contains(view, tc.text) {
			t.Fatalf("tab %d view missing %q:\n%s", tc.tab, tc.text, view)
		}
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyTab})
	if m.tab != 1 {
		t.Fatalf("Tab -> %d, want 1", m.tab)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyShiftTab})
	if m.tab != 0 {
		t.Fatalf("ShiftTab -> %d, want 0", m.tab)
	}

	// Resize to 80x24 and a narrower/smaller size; all lines fit height and
	// visible width, and keyboard state markers do not depend on color.
	for _, size := range [][2]int{{80, 24}, {60, 16}, {40, 12}} {
		m.width, m.height = size[0], size[1]
		view := stripANSI(m.View())
		lines := strings.Split(view, "\n")
		if len(lines) > size[1] {
			t.Fatalf("size %v: %d lines exceeds height", size, len(lines))
		}
		for i, line := range lines {
			if w := lipglossWidth(line); w > size[0] {
				t.Fatalf("size %v line %d width %d > %d: %q", size, i, w, size[0], line)
			}
		}
		if !strings.Contains(view, "mounted") {
			t.Fatalf("filesystem state missing at %v", size)
		}
	}
}

func TestFormValidationRejectsBeforeRequest(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	// Filesystem: nonexistent source.
	form, _ := newShareForm(m.width)
	form.source.SetValue("/definitely/not/a/real/directory")
	form.name.SetValue("bad")
	m.fsForm = form
	m.submitShareForm()
	if m.fsForm == nil || m.fsForm.err == "" {
		t.Fatalf("invalid share form not rejected inline: %#v", m.fsForm)
	}
	if m.busy["fs"] {
		t.Fatal("invalid share form sent a request")
	}
	// Filesystem: duplicate name with valid directory.
	dir := t.TempDir()
	form, _ = newShareForm(m.width)
	form.source.SetValue(dir)
	form.name.SetValue("work")
	m.fsForm = form
	m.submitShareForm()
	if m.fsForm == nil || !strings.Contains(m.fsForm.err, "duplicate") || m.busy["fs"] {
		t.Fatalf("duplicate share not rejected inline: %#v busy=%v", m.fsForm, m.busy["fs"])
	}
	// Valid directory with trailing slash (completion output) is accepted.
	form, _ = newShareForm(m.width)
	form.source.SetValue(dir + "/")
	form.name.SetValue("newshare")
	m.fsForm = form
	m.submitShareForm()
	if !m.busy["fs"] {
		t.Fatalf("valid completed share form did not launch request: err=%q", func() string {
			if m.fsForm != nil {
				return m.fsForm.err
			}
			return ""
		}())
	}
	m.busy = map[string]bool{}

	// Network: invalid port.
	nf, _ := newNetworkForm(m.width)
	nf.target.SetValue("example.com")
	nf.ports.SetValue("443,notaport")
	m.netForm = nf
	m.submitNetworkForm()
	if m.netForm == nil || m.netForm.err == "" || m.busy["net"] {
		t.Fatalf("invalid port not rejected inline: %#v busy=%v", m.netForm, m.busy["net"])
	}
	// Duplicate canonical network rule is a local no-op, not a request.
	nf, _ = newNetworkForm(m.width)
	nf.target.SetValue("EXAMPLE.COM.")
	nf.ports.SetValue("443,443")
	m.netForm = nf
	m.submitNetworkForm()
	if m.netForm != nil || m.busy["net"] {
		t.Fatalf("duplicate network rule should be visible no-op: form=%#v busy=%v", m.netForm, m.busy["net"])
	}
	if !strings.Contains(m.statusMsg, "already exists") {
		t.Fatalf("duplicate no-op not visible: status=%q", m.statusMsg)
	}
}

func TestDirectoryCompletionAndNames(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "alpha"), 0o700); err != nil {
		t.Fatal(err)
	}
	completed, _ := completeDirectoryPath(filepath.Join(root, "al"))
	// filepath.Join cleans /tmp/x to /tmp/x; completion must end in / and open.
	if !strings.HasSuffix(completed, "alpha/") {
		t.Fatalf("completion = %q, want alpha/ suffix", completed)
	}
	if !isExistingDir(completed) {
		t.Fatalf("completed directory %q rejected by validation", completed)
	}
	if got := shareNameFromSource(completed); got != "alpha" {
		t.Fatalf("shareNameFromSource = %q, want alpha", got)
	}
	if got := shareNameFromSource("/"); got != "" {
		t.Fatalf("root basename = %q, want empty", got)
	}
}

func TestBusyOnlyBlocksConflictingTab(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	m.busy["fs"] = true
	if cmd := m.openShareForm(); cmd != nil || m.fsForm != nil {
		t.Fatal("filesystem add should be disabled while fs busy")
	}
	m.handleKey(keyRune('2'))
	if m.tab != 1 {
		t.Fatalf("other tab not navigable while fs busy: tab=%d", m.tab)
	}
	if cmd := m.openNetworkForm(); cmd == nil || m.netForm == nil {
		t.Fatal("network add should remain enabled while fs busy")
	}
}

func TestUSBConfirmationsAndToggles(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	m.tab = 2
	// Row 0 is HID and must require a separate confirmation default No.
	m.usbSel = 0
	m.toggleUSB()
	if m.confirm == nil || m.confirm.kind != confirmUSBAdd || m.confirm.yes {
		t.Fatalf("HID device did not open default-No confirmation: %#v", m.confirm)
	}
	if m.busy["usb"] {
		t.Fatal("HID authorization sent before confirmation")
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.confirm != nil || m.busy["usb"] {
		t.Fatal("Enter on default No should cancel without mutation")
	}

	// Mounted storage also needs confirmation.
	m.usbSel = 2
	m.toggleUSB()
	if m.confirm == nil || m.confirm.kind != confirmUSBAdd || m.confirm.yes {
		t.Fatalf("mounted storage did not open default-No confirmation: %#v", m.confirm)
	}
	m.handleKey(keyRune('n'))
	if m.confirm != nil || m.busy["usb"] {
		t.Fatal("n did not cancel storage confirmation")
	}

	// Plain device authorizes immediately.
	m.usbSel = 1
	m.busy = map[string]bool{}
	m.toggleUSB()
	if m.confirm != nil {
		t.Fatalf("plain USB device unexpectedly required confirmation: %#v", m.confirm)
	}
	if !m.busy["usb"] {
		t.Fatal("plain USB authorization did not launch")
	}

	// Revoking an authorized present device is immediate and sends full
	// selector identity. Busy cleared first; simulate response handling only.
	m.busy = map[string]bool{}
	m.snapshot.USBDevices[0].Authorized = true
	m.snapshot.USBDevices[0].Attached = true
	m.snapshot.USBDevices[0].State = "attached"
	m.usbSel = 0
	m.toggleUSB()
	if m.busy["usb"] != true {
		t.Fatal("revocation did not launch")
	}
	// Absent authorized rule removes immediately too.
	m.busy = map[string]bool{}
	m.usbSel = 3
	m.toggleUSB()
	if m.busy["usb"] != true {
		t.Fatal("absent rule revocation did not launch")
	}
}

func TestErrorsArePersistentAndStateNotColorOnly(t *testing.T) {
	snap := testSnapshot()
	snap.Items[0].State = "failed"
	snap.Items[0].Error = "mount permission denied"
	m := newTestPolicyModel(ptrSnapshot(snap))
	view := stripANSI(m.View())
	if !strings.Contains(view, "failed") || !strings.Contains(view, "mount permission denied") {
		t.Fatalf("filesystem failure/error not textually visible:\n%s", view)
	}
	// A failed mutation response is stored in persistent error/status lines.
	cmd := m.handleMutation(policyMutationMsg{
		class: "fs", tag: "removeShare", label: "remove share work", err: errTest("permission denied"),
	})
	if cmd != nil {
		// Snapshot refresh command may be returned only on success; failure has none.
		t.Fatalf("failed mutation returned refresh cmd unexpectedly")
	}
	view = stripANSI(m.View())
	if !strings.Contains(view, "permission denied") || !strings.Contains(view, "failed") {
		t.Fatalf("mutation error not persistent in view:\n%s", view)
	}
}

func TestManagerNewFormValidatesMissingImage(t *testing.T) {
	m := newManagerModel(t.TempDir(), t.TempDir())
	m.width, m.height = 80, 24
	form, _ := newNewInstanceForm(80)
	form.name.SetValue("demo")
	m.form = form
	m.submitNewForm()
	if m.form == nil || m.form.submitting || !strings.Contains(m.form.err, "guest image") {
		t.Fatalf("new form did not reject missing image before create: %#v", m.form)
	}
	view := stripANSI(m.view())
	if !strings.Contains(view, "Guest image") {
		t.Fatalf("new form view missing image path hint:\n%s", view)
	}
}

func TestManagerDestroyRequiresStoppedAndConfirmation(t *testing.T) {
	m := newManagerModel(t.TempDir(), t.TempDir())
	m.width, m.height = 80, 24
	m.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}, state: protocol.StateRunning}}
	m.selected = 0
	m.handleKey(keyRune('d'))
	if m.confirm != nil {
		t.Fatal("destroy allowed for running instance")
	}
	m.rows[0].state = protocol.StateStopped
	m.handleKey(keyRune('d'))
	if m.confirm == nil || m.confirm.kind != confirmDestroy || m.confirm.yes {
		t.Fatalf("destroy confirmation not default No: %#v", m.confirm)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.confirm != nil || m.busy["demo"] {
		t.Fatal("Enter on default No started destroy")
	}
}

func ptrSnapshot(s protocol.Snapshot) *protocol.Snapshot { return &s }

type errTest string

func (e errTest) Error() string { return string(e) }

func lipglossWidth(s string) int {
	// Visible width for the ASCII/Unicode text used by tests; stripped ANSI.
	max := 0
	for _, line := range strings.Split(s, "\n") {
		rs := []rune(line)
		if len(rs) > max {
			max = len(rs)
		}
	}
	return max
}
