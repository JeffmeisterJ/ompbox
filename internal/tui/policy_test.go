package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
	"ompbox/internal/store"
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
		{'5', 4, "Presets"},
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
	// Filesystem: a directory removed after browsing is rejected on submit.
	form, _ := newShareForm(m.width)
	form.browser.dir = "/definitely/not/a/real/directory"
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
	form.browser.dir = dir
	form.name.SetValue("work")
	m.fsForm = form
	m.submitShareForm()
	if m.fsForm == nil || !strings.Contains(m.fsForm.err, "duplicate") || m.busy["fs"] {
		t.Fatalf("duplicate share not rejected inline: %#v busy=%v", m.fsForm, m.busy["fs"])
	}
	// A directory chosen by the browser is accepted.
	form, _ = newShareForm(m.width)
	form.browser.dir = dir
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

func TestNetworkFormDenyNetworkAndDisplay(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	m.tab = 1
	if cmd := m.openNetworkForm(); cmd == nil || m.netForm == nil {
		t.Fatal("a did not open network form")
	}
	m.handleNetFormKey(tea.KeyMsg{Type: tea.KeyCtrlA})
	m.handleNetFormKey(tea.KeyMsg{Type: tea.KeyCtrlT})
	if m.netForm.action != policy.NetworkDeny || !m.netForm.isNetwork {
		t.Fatalf("toggles: action=%q network=%v", m.netForm.action, m.netForm.isNetwork)
	}
	m.netForm.target.SetValue("172.16.0.0/16")
	m.handleNetFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.netForm != nil || !m.busy["net"] {
		t.Fatalf("deny network form did not submit: form=%#v busy=%v", m.netForm, m.busy["net"])
	}
	if !strings.Contains(m.statusMsg, "add network deny rule") {
		t.Fatalf("submission status = %q", m.statusMsg)
	}

	snap := testSnapshot()
	deny, err := policy.NormalizeNetworkRule(policy.NetworkRule{
		Action: policy.NetworkDeny, CIDR: "172.16.0.0/16", Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap.Policy.Network = append(snap.Policy.Network, deny)
	snap.Policy, err = policy.Normalize(snap.Policy)
	if err != nil {
		t.Fatal(err)
	}
	tableModel := newTestPolicyModel(ptrSnapshot(snap))
	tableModel.tab = 1
	view := stripANSI(tableModel.View())
	if !strings.Contains(view, "ACT") || !strings.Contains(view, "allow") || !strings.Contains(view, "deny") {
		t.Fatalf("network table missing action columns/values:\n%s", view)
	}
	if !strings.Contains(view, "network") || !strings.Contains(view, "172.16.0.0/16") {
		t.Fatalf("network table missing network rule:\n%s", view)
	}
}

func TestDirectoryBrowserNavigationAndNames(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"alpha", "beta", ".hidden"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := newDirBrowser(root)
	if b.dir != root {
		t.Fatalf("browser dir = %q, want %q", b.dir, root)
	}
	if len(b.entries) != 2 || b.entries[0].Name != "alpha" || b.entries[1].Name != "beta" {
		t.Fatalf("browser entries = %#v, want only visible directories alpha/beta", b.entries)
	}
	b.move(1)
	if b.selectedName() != "beta" {
		t.Fatalf("selected = %q, want beta", b.selectedName())
	}
	if err := b.enter(); err != nil {
		t.Fatal(err)
	}
	if b.dir != filepath.Join(root, "beta") || len(b.entries) != 0 {
		t.Fatalf("entered dir=%q entries=%d, want empty beta directory", b.dir, len(b.entries))
	}
	if err := b.parent(); err != nil {
		t.Fatal(err)
	}
	if b.dir != root || b.selectedName() != "beta" {
		t.Fatalf("parent dir=%q selected=%q, want root and restored beta selection", b.dir, b.selectedName())
	}
	if err := b.toggleHidden(); err != nil {
		t.Fatal(err)
	}
	if len(b.entries) != 3 || b.entries[0].Name != ".hidden" {
		t.Fatalf("hidden entries = %#v, want .hidden plus visible directories", b.entries)
	}
	if err := b.toggleHidden(); err != nil {
		t.Fatal(err)
	}
	if len(b.entries) != 2 || b.selectedName() != "beta" {
		t.Fatalf("hidden off entries=%d selected=%q, want 2 and beta", len(b.entries), b.selectedName())
	}
	if got := shareNameFromSource(filepath.Join(root, "beta")); got != "beta" {
		t.Fatalf("shareNameFromSource = %q, want beta", got)
	}
	if got := shareNameFromSource("/"); got != "" {
		t.Fatalf("root basename = %q, want empty", got)
	}
}

func TestShareFormBrowserKeysAndAutoName(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"alpha", "beta", ".hidden"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	form, _ := newShareForm(80)
	if err := form.browser.changeDir(root, ""); err != nil {
		t.Fatal(err)
	}
	form.syncShareName()
	m.fsForm = form

	// Down selects beta; Enter opens it; Backspace restores the parent selection.
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyDown})
	if got := form.browser.selectedName(); got != "beta" {
		t.Fatalf("selected after Down = %q, want beta", got)
	}
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if got := form.sourcePath(); got != filepath.Join(root, "beta") {
		t.Fatalf("source after Enter = %q, want beta directory", got)
	}
	if got := form.name.Value(); got != "beta" {
		t.Fatalf("auto name after Enter = %q, want beta", got)
	}
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyBackspace})
	if form.sourcePath() != root || form.browser.selectedName() != "beta" {
		t.Fatalf("after Backspace dir=%q selected=%q, want root/beta", form.sourcePath(), form.browser.selectedName())
	}

	// "." toggles hidden directories without losing the selection.
	m.handleFSFormKey(keyRune('.'))
	if !form.browser.showHidden || len(form.browser.entries) != 3 || form.browser.selectedName() != "beta" {
		t.Fatalf("hidden toggle entries=%d show=%v selected=%q", len(form.browser.entries), form.browser.showHidden, form.browser.selectedName())
	}
	m.handleFSFormKey(keyRune('.'))
	if form.browser.showHidden || form.browser.selectedName() != "beta" {
		t.Fatalf("hidden toggle off show=%v selected=%q", form.browser.showHidden, form.browser.selectedName())
	}

	// Re-enter beta, Tab uses the current directory and moves to Name, Enter adds.
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if form.sourcePath() != filepath.Join(root, "beta") {
		t.Fatalf("source re-enter = %q, want beta directory", form.sourcePath())
	}
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyTab})
	if form.focus != 1 {
		t.Fatalf("focus after Tab = %d, want 1 (Name)", form.focus)
	}
	if form.name.Value() != "beta" {
		t.Fatalf("name before submit = %q, want beta", form.name.Value())
	}
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if !m.busy["fs"] || m.fsForm != nil {
		t.Fatalf("Enter on Name did not submit share: busy=%v form=%v", m.busy["fs"], m.fsForm)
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

func TestActionBarsAreVisibleAndContextual(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	requireButtons := func(view string, buttons ...string) {
		t.Helper()
		for _, b := range buttons {
			if !strings.Contains(view, b) {
				t.Fatalf("view missing button %q:\n%s", b, view)
			}
		}
	}
	requireButtons(stripANSI(m.View()),
		"[a Add]", "[m Mode]", "[d Remove]", "[r Refresh]",
		"[Tab/Shift+Tab Tabs]", "[Esc Back]", "[? Help]", "[q Quit]",
	)

	m.handleKey(keyRune('2'))
	requireButtons(stripANSI(m.View()), "[a Add]", "[d Remove]", "[Esc Back]")
	m.handleKey(keyRune('3'))
	requireButtons(stripANSI(m.View()), "[Space Authorize/Revoke]", "r Rescan")
	m.handleKey(keyRune('4'))
	requireButtons(stripANSI(m.View()), "[s Stop VM]", "[o Attach]", "[Up/Down Scroll]")
	m.handleKey(keyRune('5'))
	requireButtons(stripANSI(m.View()), "[Enter Apply]", "[s Save Current]", "[Up/Down Select]")

	// Forms and confirmations replace the bar with their own actions.
	m.handleKey(keyRune('2'))
	m.handleKey(keyRune('a'))
	requireButtons(stripANSI(m.View()), "[Ctrl+A Action]", "[Ctrl+T Kind]", "[Enter Add]", "[Esc Cancel]")
	m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})

	m.handleKey(keyRune('1'))
	m.handleKey(keyRune('a'))
	m.fsForm.browser.dir = t.TempDir()
	m.fsForm.browser.entries = []dirEntry{{Name: "alpha"}}
	m.fsForm.browser.sel = 0
	requireButtons(stripANSI(m.View()),
		"[Up/Down Navigate]", "[Enter Open Dir]", "[Tab Use & Next]",
		"[Ctrl+T Mode]", "[Esc Cancel]",
	)
	m.handleKey(tea.KeyMsg{Type: tea.KeyTab})
	requireButtons(stripANSI(m.View()), "[Tab Next]", "[Enter Add]", "[Esc Cancel]")
	m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	m.handleKey(keyRune('d'))
	requireButtons(stripANSI(m.View()), "[y/Y Yes]", "[n/Esc No]", "[Enter Apply]")

	manager := newManagerModel(t.TempDir(), t.TempDir())
	manager.width, manager.height = 80, 24
	manager.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}, state: protocol.StateStopped}}
	requireButtons(stripANSI(manager.View()),
		"[Up/Down Select]", "[Enter Enter VM]", "[e Policy]", "[n New]",
		"[s Start VM]", "[d Destroy]", "[r Refresh]", "[? Help]", "[q Quit]",
	)
}

func TestManagerEnterEntersVMAndEOpensPolicy(t *testing.T) {
	m := newManagerModel(t.TempDir(), t.TempDir())
	m.width, m.height = 80, 24
	m.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}, state: protocol.StateRunning}}

	// e opens the live policy screen for a running VM without changing VM state.
	m.handleKey(keyRune('e'))
	if m.policy == nil {
		t.Fatal("e did not open the policy screen")
	}
	if m.busy["demo"] {
		t.Fatal("e launched an attach/start action")
	}
	m.policy.close()
	m.policy = nil

	// Enter starts and attaches the VM instead of opening policy.
	m.rows[0].state = protocol.StateStopped
	cmd := m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("Enter returned no start/attach command")
	}
	if m.policy != nil {
		t.Fatal("Enter opened policy instead of entering the VM")
	}
	if !m.busy["demo"] {
		t.Fatal("Enter did not start the VM before attach")
	}
}

func TestActionBarSurvivesNarrowHeightAndErrors(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	m.width, m.height = 40, 12
	m.actionErr = "very long failure message " + strings.Repeat("detail ", 40)
	m.connErr = "connection failure " + strings.Repeat("detail ", 30)
	view := stripANSI(m.View())
	for _, button := range []string{"[? Help]", "[q Quit]"} {
		if !strings.Contains(view, button) {
			t.Fatalf("policy action bar lost %q at 40x12:\n%s", button, view)
		}
	}
	lines := strings.Split(view, "\n")
	if len(lines) > 12 {
		t.Fatalf("policy view has %d lines at height 12", len(lines))
	}

	manager := newManagerModel(t.TempDir(), t.TempDir())
	manager.width, manager.height = 40, 12
	manager.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}, state: protocol.StateStopped}}
	manager.actionErr = "very long failure message " + strings.Repeat("detail ", 40)
	manager.loadErr = "list failed " + strings.Repeat("detail ", 30)
	view = stripANSI(manager.View())
	for _, button := range []string{"[? Help]", "[q Quit]"} {
		if !strings.Contains(view, button) {
			t.Fatalf("manager action bar lost %q at 40x12:\n%s", button, view)
		}
	}
	if lines := strings.Split(view, "\n"); len(lines) > 12 {
		t.Fatalf("manager view has %d lines at height 12", len(lines))
	}
}

func TestConfigureTerminalColors(t *testing.T) {
	old := lipgloss.ColorProfile()
	defer lipgloss.SetColorProfile(old)

	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("COLORTERM", "truecolor")
	configureTerminalColors()
	if got := lipgloss.ColorProfile(); got != termenv.Ascii {
		t.Fatalf("NO_COLOR profile = %v, want Ascii", got)
	}

	t.Setenv("NO_COLOR", "")
	t.Setenv("CI", "true")
	configureTerminalColors()
	if got := lipgloss.ColorProfile(); got != termenv.TrueColor {
		t.Fatalf("truecolor profile with CI=true = %v, want TrueColor", got)
	}

	t.Setenv("COLORTERM", "")
	t.Setenv("TERM", "xterm-256color")
	configureTerminalColors()
	if got := lipgloss.ColorProfile(); got != termenv.ANSI256 {
		t.Fatalf("xterm-256color profile = %v, want ANSI256", got)
	}
}

func TestNerdFontIconsUseVaporwaveColors(t *testing.T) {
	old := lipgloss.ColorProfile()
	defer lipgloss.SetColorProfile(old)
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("COLORTERM", "truecolor")
	configureTerminalColors()

	manager := newManagerModel(t.TempDir(), t.TempDir())
	manager.width, manager.height = 80, 24
	manager.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}, state: protocol.StateStopped}}
	monitor := styleIconNeon.Render(iconMonitor)
	if !strings.Contains(monitor, "\x1b[") {
		t.Fatalf("monitor icon style lost ANSI color: %q", monitor)
	}
	if !strings.Contains(manager.View(), monitor) {
		t.Fatal("manager view does not use colored monitor icon")
	}

	policy := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	view := policy.View()
	for _, badge := range []string{
		styleIconAmber.Render(iconNetwork),
		styleIconMagenta.Render(iconUSB),
		styleIconNeon.Render(iconStatus),
	} {
		if !strings.Contains(badge, "\x1b[") {
			t.Fatalf("Nerd Font icon lost ANSI color: %q", badge)
		}
		if !strings.Contains(view, badge) {
			t.Fatalf("policy tabs do not use colored icon %q", badge)
		}
	}
	policy.setTab(1)
	if !strings.Contains(policy.View(), styleIconCyan.Render(iconFiles)) {
		t.Fatal("inactive filesystem tab lacks cyan icon")
	}
}

func TestNerdFontFrameDecorationsPreserveWidth(t *testing.T) {
	actions := []actionButton{
		{Key: "n", Label: "New", Enabled: true},
		{Key: "q", Label: "Quit", Enabled: true},
	}
	title := vaporwaveTitle(iconMonitor, styleIconNeon, "Instance manager")
	for _, size := range [][2]int{{80, 24}, {40, 12}, {20, 8}, {8, 6}} {
		view := composeFramedMenu(size[0], size[1], title, nil, []string{iconStar + " body"}, nil, actions)
		lines := strings.Split(view, "\n")
		if len(lines) > size[1] {
			t.Fatalf("size %v: %d lines exceeds height", size, len(lines))
		}
		for i, line := range lines {
			if got := lipgloss.Width(line); got > size[0] {
				t.Fatalf("size %v line %d width %d > %d: %q", size, i, got, size[0], line)
			}
		}
	}
}

func TestFormDefaultsAndSuggestions(t *testing.T) {
	form, _ := newShareForm(80)
	if form.mode != policy.RO {
		t.Fatalf("share form default mode = %q, want ro", form.mode)
	}
	if form.browser == nil || form.browser.dir == "" || form.name.Placeholder == "" {
		t.Fatalf("share form defaults missing: browser=%#v placeholder=%q", form.browser, form.name.Placeholder)
	}
	if form.focus != 0 {
		t.Fatalf("share form initial focus = %d, want source browser", form.focus)
	}
	form.browser.entries = []dirEntry{{Name: "alpha"}, {Name: "beta"}}
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	m.fsForm = form
	view := stripANSI(m.View())
	for _, button := range []string{"[Up/Down Navigate]", "[Enter Open Dir]", "[Tab Use & Next]", "[Esc Cancel]"} {
		if !strings.Contains(view, button) {
			t.Fatalf("share form view missing button %q:\n%s", button, view)
		}
	}
	if !strings.Contains(view, form.sourcePath()) {
		t.Fatalf("share form view does not show current directory %q", form.sourcePath())
	}

	nf, _ := newNetworkForm(80)
	if got := nf.ports.Value(); got != "" {
		t.Fatalf("network form default ports = %q, want blank (full range)", got)
	}
	if !strings.Contains(nf.ports.Placeholder, "0-65535") {
		t.Fatalf("network form ports placeholder = %q, want full-range hint", nf.ports.Placeholder)
	}
	if nf.action != policy.NetworkAllow || nf.isNetwork || nf.focus != 2 || nf.target.Placeholder == "" {
		t.Fatalf("network form defaults: action=%q isNetwork=%v focus=%d placeholder=%q", nf.action, nf.isNetwork, nf.focus, nf.target.Placeholder)
	}
	before := nf.target.Placeholder
	nf.toggleKind()
	if !nf.isNetwork || nf.target.Placeholder == before {
		t.Fatalf("network kind/placeholder did not change: network=%v placeholder=%q", nf.isNetwork, nf.target.Placeholder)
	}
	nf.toggleAction()
	if nf.action != policy.NetworkDeny {
		t.Fatalf("network action after toggle = %q, want deny", nf.action)
	}
	nf.toggleAction()
	if nf.action != policy.NetworkAllow {
		t.Fatalf("network action after second toggle = %q, want allow", nf.action)
	}

	manager := newManagerModel(t.TempDir(), t.TempDir())
	manager.width, manager.height = 80, 24
	cmd := manager.handleKey(keyRune('n'))
	if manager.form == nil {
		t.Fatal("n did not open the new-instance form")
	}
	if cmd == nil {
		t.Fatal("new-instance form did not focus its first input")
	}
	if got := manager.form.name.Value(); got != "sandbox" {
		t.Fatalf("suggested instance name = %q, want sandbox", got)
	}
	if manager.form.memory.Value() != "4096" || manager.form.vcpus.Value() != "2" || manager.form.disk.Value() != "20" {
		t.Fatalf("new-instance defaults: memory=%q vcpus=%q disk=%q",
			manager.form.memory.Value(), manager.form.vcpus.Value(), manager.form.disk.Value())
	}
	requireButton := func(view, button string) {
		t.Helper()
		if !strings.Contains(stripANSI(view), button) {
			t.Fatalf("form view missing %q:\n%s", button, stripANSI(view))
		}
	}
	requireButton(manager.View(), "[Enter Create]")
	requireButton(manager.View(), "[Esc Cancel]")

	manager.form = nil
	manager.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "sandbox"}}}
	manager.handleKey(keyRune('n'))
	if got := manager.form.name.Value(); got != "sandbox-2" {
		t.Fatalf("next suggested instance name = %q, want sandbox-2", got)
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

func TestPresetsTabListsAppliesAndConfirms(t *testing.T) {
	dataRoot := t.TempDir()
	custom := policy.Preset{
		Name:        "mine",
		Description: "Custom saved policy",
		Policy: policy.Policy{
			Network: []policy.NetworkRule{{Action: policy.NetworkAllow, Host: "example.com", Ports: []int{443}}},
		},
	}
	if _, err := store.SaveCustomPreset(dataRoot, custom); err != nil {
		t.Fatal(err)
	}
	m := newPolicyModel(dataRoot, t.TempDir(), "test", true)
	m.width, m.height = 80, 24
	m.applySnapshot(*ptrSnapshot(testSnapshot()))
	m.handleKey(keyRune('5'))
	if m.tab != 4 {
		t.Fatalf("5 -> tab %d, want Presets tab", m.tab)
	}
	view := stripANSI(m.View())
	for _, want := range []string{"Presets", "offline", "web", "web-public", "dev", "mine", "built-in", "custom", "[Enter Apply]", "[s Save Current]", "(d Delete)"} {
		if !strings.Contains(view, want) {
			t.Fatalf("presets view missing %q:\n%s", want, view)
		}
	}

	// Built-in presets cannot be deleted.
	m.presetSel = 0
	m.handleKey(keyRune('d'))
	if m.confirm != nil {
		t.Fatal("built-in preset opened delete confirmation")
	}
	if !strings.Contains(m.statusMsg, "built-in") {
		t.Fatalf("built-in delete status = %q", m.statusMsg)
	}

	// Selecting the custom preset enables delete and opens an apply confirmation.
	for i, p := range m.presets {
		if p.Name == "mine" {
			m.presetSel = i
		}
	}
	if !strings.Contains(stripANSI(m.View()), "[d Delete]") {
		t.Fatalf("custom preset does not enable delete:\n%s", stripANSI(m.View()))
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.confirm == nil || m.confirm.kind != confirmApplyPreset || m.confirm.yes || m.confirm.presetName != "mine" {
		t.Fatalf("apply confirmation = %#v", m.confirm)
	}
	if !strings.Contains(stripANSI(m.View()), "Apply policy preset") || !strings.Contains(stripANSI(m.View()), "mine") {
		t.Fatalf("apply confirmation not rendered:\n%s", stripANSI(m.View()))
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.confirm != nil || m.busy["preset"] {
		t.Fatal("Enter on default-No applied the preset")
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	m.handleKey(keyRune('y'))
	if m.confirm != nil || !m.busy["preset"] {
		t.Fatalf("confirmed apply did not launch request: confirm=%#v busy=%v", m.confirm, m.busy)
	}
	if !strings.Contains(m.statusMsg, "apply preset mine") {
		t.Fatalf("apply status = %q", m.statusMsg)
	}
}

func TestPresetSaveFormAndDeleteCustom(t *testing.T) {
	dataRoot := t.TempDir()
	m := newPolicyModel(dataRoot, t.TempDir(), "test", true)
	m.width, m.height = 80, 24
	m.applySnapshot(*ptrSnapshot(testSnapshot()))
	m.handleKey(keyRune('5'))
	m.handleKey(keyRune('s'))
	if m.presetForm == nil {
		t.Fatal("s did not open the save-preset form")
	}
	view := stripANSI(m.View())
	for _, want := range []string{"Save policy as preset", "[Enter Save Preset]", "[Esc Cancel]", "presets.json"} {
		if !strings.Contains(view, want) {
			t.Fatalf("preset form view missing %q:\n%s", want, view)
		}
	}
	m.presetForm.name.SetValue("my_preset")
	m.presetForm.description.SetValue("Saved from test instance")
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.presetForm != nil {
		t.Fatalf("preset form stayed open after save: %#v", m.presetForm)
	}
	if m.actionErr != "" || !strings.Contains(m.statusMsg, "preset saved: my_preset") {
		t.Fatalf("save status=%q actionErr=%q", m.statusMsg, m.actionErr)
	}
	custom, err := store.LoadCustomPresets(dataRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(custom) != 1 || custom[0].Name != "my_preset" || custom[0].Description != "Saved from test instance" {
		t.Fatalf("saved custom presets = %+v", custom)
	}
	if len(custom[0].Policy.Shares) != 1 || len(custom[0].Policy.Network) != 1 || len(custom[0].Policy.USB) != 1 {
		t.Fatalf("saved preset policy lost entries: %+v", custom[0].Policy)
	}
	if custom[0].Policy.Generation != 0 {
		t.Fatalf("saved preset generation = %d, want 0", custom[0].Policy.Generation)
	}
	selected, ok := m.selectedPreset()
	if !ok || selected.Name != "my_preset" || selected.Builtin {
		t.Fatalf("saved preset not selected: %+v", selected)
	}

	// Duplicate or built-in names fail inline and stay in the form.
	m.handleKey(keyRune('s'))
	m.presetForm.name.SetValue("web")
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.presetForm == nil || !strings.Contains(m.presetForm.err, "built-in") {
		t.Fatalf("built-in name save did not fail inline: %#v", m.presetForm)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	if m.presetForm != nil {
		t.Fatal("Esc did not close preset form")
	}

	// Delete the custom preset with confirmation.
	for i, p := range m.presets {
		if p.Name == "my_preset" {
			m.presetSel = i
		}
	}
	m.handleKey(keyRune('d'))
	if m.confirm == nil || m.confirm.kind != confirmPresetDelete || m.confirm.yes || m.confirm.presetName != "my_preset" {
		t.Fatalf("delete confirmation = %#v", m.confirm)
	}
	m.handleKey(keyRune('y'))
	if m.confirm != nil {
		t.Fatal("delete confirmation remained after y")
	}
	if m.actionErr != "" || !strings.Contains(m.statusMsg, "preset deleted: my_preset") {
		t.Fatalf("delete status=%q actionErr=%q", m.statusMsg, m.actionErr)
	}
	custom, err = store.LoadCustomPresets(dataRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(custom) != 0 {
		t.Fatalf("custom presets after delete = %+v", custom)
	}
}

func TestNewInstanceFormChoosesPreset(t *testing.T) {
	dataRoot := t.TempDir()
	custom := policy.Preset{
		Name:        "mine",
		Description: "Custom choice",
		Policy: policy.Policy{
			Network: []policy.NetworkRule{{Action: policy.NetworkAllow, Host: "example.com", Ports: []int{443}}},
		},
	}
	if _, err := store.SaveCustomPreset(dataRoot, custom); err != nil {
		t.Fatal(err)
	}
	m := newManagerModel(dataRoot, t.TempDir())
	m.width, m.height = 80, 24
	m.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}, state: protocol.StateStopped}}
	m.handleKey(keyRune('n'))
	if m.form == nil {
		t.Fatal("n did not open the new-instance form")
	}
	view := stripANSI(m.View())
	if !strings.Contains(view, "Policy") || !strings.Contains(view, "offline") {
		t.Fatalf("new form missing policy selector:\n%s", view)
	}
	if p, ok := m.form.selectedPreset(); !ok || p.Name != "offline" {
		t.Fatalf("default preset = %+v ok=%v, want offline", p, ok)
	}
	// Shift+Tab from Name reaches OMP Config, then Policy; left/right cycles presets.
	m.handleKey(tea.KeyMsg{Type: tea.KeyShiftTab})
	if m.form.focus != 5 {
		t.Fatalf("Shift+Tab from Name focused %d, want OMP Config (5)", m.form.focus)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyShiftTab})
	if m.form.focus != 4 {
		t.Fatalf("Shift+Tab from OMP Config focused %d, want Policy (4)", m.form.focus)
	}
	if !strings.Contains(stripANSI(m.View()), "[Left/Right Preset]") {
		t.Fatalf("Policy focus does not enable preset button:\n%s", stripANSI(m.View()))
	}
	foundCustom := false
	for range len(m.form.presets) {
		p, _ := m.form.selectedPreset()
		if p.Name == "mine" {
			foundCustom = true
			break
		}
		m.handleKey(tea.KeyMsg{Type: tea.KeyRight})
	}
	if !foundCustom {
		t.Fatal("could not cycle to custom preset")
	}
	p, ok := m.form.selectedPreset()
	if !ok || p.Name != "mine" || p.Policy.Network[0].Host != "example.com" {
		t.Fatalf("selected custom preset = %+v", p)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyLeft})
	if p, _ := m.form.selectedPreset(); p.Name == "mine" {
		t.Fatal("Left did not move preset selection")
	}
}

func TestShareBrowserStartsInCWDOrLastAddedAndCWDSpecial(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"one", "two"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldWD) }()

	snap := testSnapshot()
	snap.Policy.Shares = []policy.Share{}
	snap.Policy, err = policy.Normalize(snap.Policy)
	if err != nil {
		t.Fatal(err)
	}
	m := newPolicyModel(t.TempDir(), t.TempDir(), "test", true)
	m.width, m.height = 80, 24
	m.applySnapshot(snap)
	m.openShareForm()
	if m.fsForm == nil {
		t.Fatal("openShareForm did not open")
	}
	if got := m.fsForm.browser.dir; got != root {
		t.Fatalf("browser with no shares started in %q, want CWD %q", got, root)
	}

	// c selects the special cwd source, which resolves at supervisor start.
	m.handleFSFormKey(keyRune('c'))
	if !m.fsForm.useCWD || m.fsForm.sourcePath() != policy.CWDSource {
		t.Fatalf("c did not select cwd special: useCWD=%v source=%q", m.fsForm.useCWD, m.fsForm.sourcePath())
	}
	view := stripANSI(m.View())
	if !strings.Contains(view, "cwd →") || !strings.Contains(view, "[c Use Dir]") {
		t.Fatalf("cwd special not shown/action bar not updated:\n%s", view)
	}
	m.handleFSFormKey(keyRune('c'))
	if m.fsForm.useCWD || m.fsForm.sourcePath() != root {
		t.Fatalf("second c did not restore directory source: useCWD=%v source=%q", m.fsForm.useCWD, m.fsForm.sourcePath())
	}
	// Pressing c and then Tab uses cwd source for submission.
	m.handleFSFormKey(keyRune('c'))
	m.fsForm.name.SetValue("project")
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyTab})
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if !m.busy["fs"] || m.fsForm != nil || m.pendingShareDir != "" {
		t.Fatalf("cwd share submit state busy=%v form=%v pending=%q", m.busy["fs"], m.fsForm, m.pendingShareDir)
	}
	m.handleMutation(policyMutationMsg{class: "fs", tag: "addShare", label: "add share project", resp: protocol.Response{OK: true}})

	// Adding a directory share remembers it as the start directory for the
	// next add form.
	m.openShareForm()
	if m.fsForm == nil {
		t.Fatal("second openShareForm did not open")
	}
	if got := m.fsForm.browser.dir; got != root {
		t.Fatalf("browser without last-added dir started in %q, want CWD %q", got, root)
	}
	oneDir := filepath.Join(root, "one")
	if err := m.fsForm.browser.changeDir(oneDir, ""); err != nil {
		t.Fatal(err)
	}
	m.fsForm.syncShareName()
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyTab})
	m.handleFSFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if !m.busy["fs"] || m.pendingShareDir != oneDir {
		t.Fatalf("directory share submit pending=%q busy=%v", m.pendingShareDir, m.busy["fs"])
	}
	m.handleMutation(policyMutationMsg{class: "fs", tag: "addShare", label: "add share one", resp: protocol.Response{OK: true}})
	if m.lastShareDir != oneDir {
		t.Fatalf("lastShareDir = %q, want %q", m.lastShareDir, oneDir)
	}
	m.openShareForm()
	if m.fsForm == nil {
		t.Fatal("third openShareForm did not open")
	}
	if got := m.fsForm.browser.dir; got != oneDir {
		t.Fatalf("browser after adding share started in %q, want last added %q", got, oneDir)
	}
}

func TestNetworkFormPortRangesAndFullRangeValidation(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	m.tab = 1
	if cmd := m.openNetworkForm(); cmd == nil || m.netForm == nil {
		t.Fatal("openNetworkForm did not open")
	}
	m.netForm.target.SetValue("example.com")
	m.netForm.ports.SetValue("9000-8000")
	m.handleNetFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.netForm == nil || m.netForm.err == "" || m.busy["net"] {
		t.Fatalf("invalid reversed range not rejected inline: form=%#v busy=%v", m.netForm, m.busy["net"])
	}
	m.netForm.ports.SetValue("0,80,8000-9000")
	m.handleNetFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.netForm != nil || !m.busy["net"] {
		t.Fatalf("valid ports/ranges not submitted: form=%#v busy=%v", m.netForm, m.busy["net"])
	}
}
