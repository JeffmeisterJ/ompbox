package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"ompbox/internal/control"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
)

// RunPolicy opens one instance's policy screen directly.
func RunPolicy(dataRoot, runtimeRoot, name string) error {
	configureTerminalColors()
	m := newPolicyModel(dataRoot, runtimeRoot, name, false)
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

type policyModel struct {
	dataRoot    string
	runtimeRoot string
	name        string
	fromManager bool
	client      *control.Client

	width  int
	height int

	snapshot    protocol.Snapshot
	hasSnapshot bool
	tab         int

	busy map[string]bool

	fsSel          int
	netSel         int
	forwardSel     int
	networkSection int // 0 Firewall, 1 Local port forwards
	usbSel         int
	statusScroll   int
	statusDetails  bool

	snapInFlight    bool
	usbScanInFlight bool

	actionErr string
	connErr   string
	statusMsg string

	presets    []policy.Preset
	presetsErr string
	presetSel  int
	presetForm *presetForm

	lastShareDir    string
	pendingShareDir string

	fsForm        *shareForm
	netForm       *networkForm
	forwardForm   *portForwardForm
	confirm       *confirmState
	help          bool
	exitToManager bool
}

type snapshotMsg struct {
	snap *protocol.Snapshot
	err  error
}

type usbScanMsg struct {
	resp protocol.Response
	err  error
}

type policyMutationMsg struct {
	class      string
	tag        string
	label      string
	resp       protocol.Response
	err        error
	thenAttach bool
}

type policyTickMsg time.Time
type policyUSBTickMsg time.Time

func newPolicyModel(dataRoot, runtimeRoot, name string, fromManager bool) *policyModel {
	client, _ := control.NewClient(dataRoot, runtimeRoot, name)
	m := &policyModel{
		dataRoot:    dataRoot,
		runtimeRoot: runtimeRoot,
		name:        name,
		fromManager: fromManager,
		client:      client,
		width:       80,
		height:      24,
		busy:        make(map[string]bool),
	}
	m.reloadPresets()
	return m
}

func (m *policyModel) Init() tea.Cmd {
	var cmds []tea.Cmd
	cmds = append(cmds, waitPolicyTick(pollInterval), waitPolicyUSBTick(usbPollInterval))
	if cmd := m.startSnapshot(); cmd != nil {
		cmds = append(cmds, cmd)
	}
	return batchCmds(cmds)
}

func (m *policyModel) close() {
	c := m.client
	m.client = nil
	if c != nil {
		// Close asynchronously so a slow in-flight snapshot does not block the
		// UI thread while leaving a policy screen or quitting.
		go c.Close()
	}
}

func (m *policyModel) quit() tea.Cmd {
	m.close()
	return tea.Quit
}

func (m *policyModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	return m, m.update(msg)
}

func (m *policyModel) View() string {
	return m.view()
}

func waitPolicyTick(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return policyTickMsg(t) })
}

func waitPolicyUSBTick(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return policyUSBTickMsg(t) })
}

func fetchSnapshotCmd(client *control.Client) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), snapshotRequestTimeout+4*time.Second)
		defer cancel()
		resp, err := client.Request(ctx, protocol.MethodSnapshot, nil, snapshotRequestTimeout)
		if err != nil {
			return snapshotMsg{err: err}
		}
		if errText := responseError(resp, nil); errText != "" {
			return snapshotMsg{err: errors.New(errText)}
		}
		if resp.Snapshot == nil {
			return snapshotMsg{err: errors.New("empty snapshot")}
		}
		return snapshotMsg{snap: resp.Snapshot}
	}
}

func scanUSBCmd(client *control.Client) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), usbScanTimeout+5*time.Second)
		defer cancel()
		resp, err := client.Request(ctx, protocol.MethodScanUSB, nil, usbScanTimeout)
		return usbScanMsg{resp: resp, err: err}
	}
}

func (m *policyModel) startSnapshot() tea.Cmd {
	if m.client == nil || m.snapInFlight {
		return nil
	}
	m.snapInFlight = true
	return fetchSnapshotCmd(m.client)
}

func (m *policyModel) startUSBCheck() tea.Cmd {
	if m.client == nil || m.tab != 2 || m.usbScanInFlight || m.busy["usb"] {
		return nil
	}
	m.usbScanInFlight = true
	return scanUSBCmd(m.client)
}

func (m *policyModel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		if m.fsForm != nil {
			m.fsForm.setWidth(m.width)
		}
		if m.netForm != nil {
			m.netForm.setWidth(m.width)
		}
		if m.forwardForm != nil {
			m.forwardForm.setWidth(m.width)
		}
		if m.presetForm != nil {
			m.presetForm.setWidth(m.width)
		}
		return nil
	case snapshotMsg:
		return m.handleSnapshot(msg)
	case usbScanMsg:
		return m.handleUSBScan(msg)
	case policyMutationMsg:
		return m.handleMutation(msg)
	case attachDoneMsg:
		return m.handleAttachDone(msg)
	case policyTickMsg:
		cmds := []tea.Cmd{waitPolicyTick(pollInterval)}
		if cmd := m.startSnapshot(); cmd != nil {
			cmds = append(cmds, cmd)
		}
		return batchCmds(cmds)
	case policyUSBTickMsg:
		cmds := []tea.Cmd{waitPolicyUSBTick(usbPollInterval)}
		if m.tab == 2 {
			if cmd := m.startUSBCheck(); cmd != nil {
				cmds = append(cmds, cmd)
			}
		}
		return batchCmds(cmds)
	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return nil
}

func (m *policyModel) handleSnapshot(msg snapshotMsg) tea.Cmd {
	m.snapInFlight = false
	if msg.err != nil {
		m.connErr = "snapshot: " + msg.err.Error()
		return nil
	}
	m.connErr = ""
	if msg.snap != nil {
		m.applySnapshot(*msg.snap)
	}
	return nil
}

func (m *policyModel) handleUSBScan(msg usbScanMsg) tea.Cmd {
	m.usbScanInFlight = false
	if msg.err != nil {
		m.connErr = "usb scan: " + msg.err.Error()
		return nil
	}
	if errText := responseError(msg.resp, nil); errText != "" {
		m.connErr = "usb scan: " + errText
		return nil
	}
	m.connErr = ""
	if msg.resp.Snapshot != nil {
		m.applySnapshot(*msg.resp.Snapshot)
	}
	return nil
}

func (m *policyModel) applySnapshot(snap protocol.Snapshot) {
	if m.hasSnapshot && snap.Generation < m.snapshot.Generation {
		return
	}
	m.snapshot = snap
	m.hasSnapshot = true
	m.fsSel = clampIndex(m.fsSel, len(snap.Policy.Shares))
	m.netSel = clampIndex(m.netSel, len(snap.Policy.Network))
	m.forwardSel = clampIndex(m.forwardSel, len(snap.Policy.PortForwards))
	m.usbSel = clampIndex(m.usbSel, len(usbRowsFromSnapshot(&m.snapshot)))
}

func (m *policyModel) handleMutation(msg policyMutationMsg) tea.Cmd {
	delete(m.busy, msg.class)
	if msg.resp.Snapshot != nil {
		m.applySnapshot(*msg.resp.Snapshot)
	}
	if errText := responseError(msg.resp, msg.err); errText != "" {
		m.actionErr = msg.label + ": " + errText
		m.statusMsg = msg.label + " failed"
		if msg.tag == "addShare" {
			m.pendingShareDir = ""
		}
		return nil
	}
	m.actionErr = ""
	switch msg.tag {
	case "addShare":
		if m.pendingShareDir != "" {
			m.lastShareDir = m.pendingShareDir
		}
		m.pendingShareDir = ""
		if m.fsForm != nil {
			m.fsForm = nil
		}
		m.statusMsg = "filesystem share added"
	case "removeShare":
		m.lastShareDir = ""
		m.statusMsg = "filesystem share removal applied"
	case "setShareMode":
		m.statusMsg = "filesystem share mode applied"
	case "addNetworkRule":
		if m.netForm != nil {
			m.netForm = nil
		}
		m.statusMsg = "network rule added"
	case "addPortForward":
		if m.forwardForm != nil {
			m.forwardForm = nil
		}
		m.networkSection = 1
		m.statusMsg = "port forward added"
	case "updatePortForward":
		if m.forwardForm != nil {
			m.forwardForm = nil
		}
		m.networkSection = 1
		m.statusMsg = "port forward updated"
	case "removePortForward":
		m.networkSection = 1
		m.statusMsg = "port forward removed"
	case "updateNetworkRule":
		if m.netForm != nil {
			m.netForm = nil
		}
		m.statusMsg = "network rule updated"
	case "removeNetworkRule":
		m.statusMsg = "network rule removed"
	case "applyPreset":
		m.lastShareDir = ""
		m.statusMsg = "policy preset applied"
	case "authorizeUsb":
		m.statusMsg = "USB authorization applied"
	case "revokeUsb":
		m.statusMsg = "USB authorization revoked"
	case "startVM":
		m.statusMsg = "VM started"
		if msg.thenAttach {
			if msg.resp.Snapshot != nil && msg.resp.Snapshot.VMState != "" && msg.resp.Snapshot.VMState != protocol.StateRunning {
				m.actionErr = "cannot attach: VM is " + msg.resp.Snapshot.VMState
				m.statusMsg = "attach blocked"
				return nil
			}
			m.statusMsg = "VM started; attaching ..."
			return attachExecCmd(m.name)
		}
	case "stopVM":
		m.statusMsg = "VM stopped"
	default:
		m.statusMsg = msg.label + " ok"
	}
	return m.refreshAfterMutation()
}

func (m *policyModel) handleAttachDone(msg attachDoneMsg) tea.Cmd {
	if msg.err != nil {
		m.actionErr = "attach: " + msg.err.Error()
		m.statusMsg = "attach failed"
	} else {
		m.statusMsg = "attach exited"
	}
	return m.startSnapshot()
}

func (m *policyModel) refreshAfterMutation() tea.Cmd {
	var cmds []tea.Cmd
	if cmd := m.startSnapshot(); cmd != nil {
		cmds = append(cmds, cmd)
	}
	if m.tab == 2 {
		if cmd := m.startUSBCheck(); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	return batchCmds(cmds)
}

func (m *policyModel) anyBusy() bool {
	for _, b := range m.busy {
		if b {
			return true
		}
	}
	return false
}

func (m *policyModel) handleKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	if key == "ctrl+c" {
		return m.quit()
	}
	if m.fsForm != nil {
		return m.handleFSFormKey(msg)
	}
	if m.netForm != nil {
		return m.handleNetFormKey(msg)
	}
	if m.forwardForm != nil {
		return m.handlePortForwardFormKey(msg)
	}
	if m.presetForm != nil {
		return m.handlePresetFormKey(msg)
	}
	if m.confirm != nil {
		return m.handleConfirmKey(msg)
	}
	if m.help {
		switch key {
		case "?", "esc", "enter":
			m.help = false
		case "q":
			return m.quit()
		}
		return nil
	}
	switch key {
	case "q":
		return m.quit()
	case "?":
		m.help = true
		return nil
	case "esc":
		if m.fromManager {
			if m.anyBusy() {
				m.statusMsg = "request in progress; wait before leaving policy screen"
				return nil
			}
			m.exitToManager = true
		}
		return nil
	case "tab":
		return m.setTab((m.tab + 1) % 5)
	case "shift+tab":
		return m.setTab((m.tab + 4) % 5)
	case "1":
		return m.setTab(0)
	case "2":
		return m.setTab(1)
	case "3":
		return m.setTab(2)
	case "4":
		return m.setTab(3)
	case "5":
		return m.setTab(4)
	case "r":
		if m.tab == 4 {
			m.reloadPresets()
			m.statusMsg = "presets refreshed"
			return nil
		}
		return m.refreshNow()
	}

	switch m.tab {
	case 0:
		sharesLen := 0
		if m.hasSnapshot {
			sharesLen = len(m.snapshot.Policy.Shares)
		}
		switch key {
		case "up", "k":
			m.fsSel = clampIndex(m.fsSel-1, sharesLen)
			return nil
		case "down", "j":
			m.fsSel = clampIndex(m.fsSel+1, sharesLen)
			return nil
		case "a":
			return m.openShareForm()
		case "m":
			return m.toggleShareMode()
		case "d":
			return m.confirmRemoveShare()
		}
	case 1:
		if key == "left" || key == "right" {
			m.networkSection = 1 - m.networkSection
			return nil
		}
		if m.networkSection == 1 {
			return m.handlePortForwardKey(msg)
		}
		rulesLen := 0
		if m.hasSnapshot {
			rulesLen = len(m.snapshot.Policy.Network)
		}
		switch key {
		case "up", "k":
			m.netSel = clampIndex(m.netSel-1, rulesLen)
			return nil
		case "down", "j":
			m.netSel = clampIndex(m.netSel+1, rulesLen)
			return nil
		case "a":
			return m.openNetworkForm()
		case "enter":
			return m.openEditNetworkForm()
		case "d":
			return m.confirmRemoveNetwork()
		}
	case 2:
		rowsLen := 0
		if m.hasSnapshot {
			rowsLen = len(usbRowsFromSnapshot(&m.snapshot))
		}
		switch key {
		case "up", "k":
			m.usbSel = clampIndex(m.usbSel-1, rowsLen)
			return nil
		case "down", "j":
			m.usbSel = clampIndex(m.usbSel+1, rowsLen)
			return nil
		}
		if isSpaceKey(key) {
			return m.toggleUSB()
		}
	case 3:
		switch key {
		case "d":
			m.statusDetails = !m.statusDetails
			m.statusScroll = 0
			return nil
		case "up", "k":
			if m.statusScroll > 0 {
				m.statusScroll--
			}
		case "down", "j":
			m.statusScroll++
		case "pgup":
			m.statusScroll -= m.statusPageStep()
			if m.statusScroll < 0 {
				m.statusScroll = 0
			}
		case "pgdown":
			m.statusScroll += m.statusPageStep()
		case "s":
			return m.statusStartStop()
		case "o":
			return m.statusAttach()
		}
	case 4:
		switch key {
		case "up", "k":
			m.presetSel = clampIndex(m.presetSel-1, len(m.presets))
			return nil
		case "down", "j":
			m.presetSel = clampIndex(m.presetSel+1, len(m.presets))
			return nil
		case "enter":
			return m.confirmApplyPreset()
		case "s":
			return m.openSavePresetForm()
		case "d":
			return m.confirmDeletePreset()
		}
	}
	return nil
}

func isSpaceKey(key string) bool {
	return key == " " || key == "space"
}

func (m *policyModel) statusPageStep() int {
	step := m.height - 8
	if step < 3 {
		step = 3
	}
	return step
}

func (m *policyModel) setTab(tab int) tea.Cmd {
	if tab < 0 || tab > 4 || tab == m.tab {
		return nil
	}
	if tab == 1 {
		m.networkSection = 0
	}
	m.tab = tab
	if tab == 4 {
		m.reloadPresets()
	}
	if tab == 2 {
		if cmd := m.startUSBCheck(); cmd != nil {
			m.statusMsg = "scanning USB ..."
			return cmd
		}
	}
	return nil
}

func (m *policyModel) refreshNow() tea.Cmd {
	if m.tab == 2 {
		if m.busy["usb"] || m.usbScanInFlight {
			m.statusMsg = "USB operation in progress; scan skipped"
			return nil
		}
		cmd := m.startUSBCheck()
		if cmd != nil {
			m.statusMsg = "scanning USB ..."
		}
		return cmd
	}
	if m.snapInFlight {
		m.statusMsg = "refresh already in progress"
		return nil
	}
	cmd := m.startSnapshot()
	if cmd != nil {
		m.statusMsg = "refreshing snapshot ..."
	}
	return cmd
}

// ---------------------------------------------------------------------------
// Filesystem tab

func (m *policyModel) openShareForm() tea.Cmd {
	if m.busy["fs"] {
		m.statusMsg = "filesystem request in progress; add disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot add share: policy snapshot not loaded yet"
		m.statusMsg = "add share blocked"
		return nil
	}
	if len(m.snapshot.Policy.Shares) >= policy.MaxShares {
		err := fmt.Errorf("cannot add share: limit %d reached", policy.MaxShares)
		m.actionErr = err.Error()
		m.statusMsg = "add share blocked"
		return nil
	}
	startDir := m.lastShareDir
	if startDir == "" && m.hasSnapshot {
		shares := m.snapshot.Policy.Shares
		for i := len(shares) - 1; i >= 0; i-- {
			if !policy.IsCWDSource(shares[i].Source) {
				startDir = shares[i].Source
				break
			}
		}
	}
	form, cmd := newShareForm(m.width, startDir)
	m.fsForm = form
	m.statusMsg = "add filesystem share (starts in " + form.browser.dir + ")"
	return cmd
}

func (m *policyModel) handleFSFormKey(msg tea.KeyMsg) tea.Cmd {
	f := m.fsForm
	key := msg.String()
	if formQuitKey(key, f.focus == 1) {
		return m.quit()
	}
	if key == "ctrl+c" {
		return m.quit()
	}
	switch key {
	case "esc":
		m.fsForm = nil
		m.statusMsg = "add share cancelled"
		return nil
	case "ctrl+t":
		if f.mode == policy.RO {
			f.mode = policy.RW
		} else {
			f.mode = policy.RO
		}
		return nil
	case "tab":
		if f.focus == 0 {
			f.syncShareName()
		}
		return f.moveFocus(1)
	case "shift+tab":
		return f.moveFocus(-1)
	case "up":
		if f.focus == 0 {
			f.useDirectorySource()
			f.browser.move(-1)
			return nil
		}
		return f.moveFocus(-1)
	case "down":
		if f.focus == 0 {
			f.useDirectorySource()
			f.browser.move(1)
			return nil
		}
		return f.moveFocus(1)
	case "pgup":
		if f.focus == 0 {
			f.useDirectorySource()
			f.browser.page(-1, 5)
		}
		return nil
	case "pgdown":
		if f.focus == 0 {
			f.useDirectorySource()
			f.browser.page(1, 5)
		}
		return nil
	case "home":
		if f.focus == 0 {
			f.useDirectorySource()
			f.browser.home(false)
		}
		return nil
	case "end":
		if f.focus == 0 {
			f.useDirectorySource()
			f.browser.home(true)
		}
		return nil
	case "enter":
		if f.focus == 0 {
			f.useDirectorySource()
			_ = f.browser.enter()
			f.syncShareName()
			return nil
		}
		return m.submitShareForm()
	default:
		if f.focus == 2 {
			if isSpaceKey(key) || key == "left" || key == "right" {
				if f.mode == policy.RO {
					f.mode = policy.RW
				} else {
					f.mode = policy.RO
				}
			}
			return nil
		}
		if f.focus == 0 {
			switch key {
			case "k":
				f.useDirectorySource()
				f.browser.move(-1)
			case "j":
				f.useDirectorySource()
				f.browser.move(1)
			case "l", "right":
				f.useDirectorySource()
				_ = f.browser.enter()
				f.syncShareName()
			case "left", "backspace":
				f.useDirectorySource()
				_ = f.browser.parent()
				f.syncShareName()
			case ".":
				f.useDirectorySource()
				_ = f.browser.toggleHidden()
			case "r":
				_ = f.browser.refresh()
			case "c":
				if f.useCWD {
					f.useDirectorySource()
				} else {
					f.useCWDSource()
				}
				m.statusMsg = "share source: " + f.sourcePath()
			}
			return nil
		}
		f.nameEdited = true
		var cmd tea.Cmd
		f.name, cmd = f.name.Update(msg)
		return cmd
	}
}

func (m *policyModel) setShareFormError(err error) tea.Cmd {
	if m.fsForm != nil {
		m.fsForm.err = err.Error()
	}
	m.actionErr = "add share: " + err.Error()
	m.statusMsg = "validation failed"
	return nil
}

func (m *policyModel) submitShareForm() tea.Cmd {
	f := m.fsForm
	if f == nil {
		return nil
	}
	if m.busy["fs"] {
		m.statusMsg = "filesystem request in progress; wait for it"
		return nil
	}
	if !m.hasSnapshot {
		return m.setShareFormError(errors.New("policy snapshot not loaded yet"))
	}
	f.err = ""
	sourceRaw := strings.TrimSpace(f.sourcePath())
	if sourceRaw == "" {
		return m.setShareFormError(errors.New("source path is required"))
	}
	canon, err := policy.ValidateNewShareSource(sourceRaw)
	if err != nil {
		return m.setShareFormError(err)
	}
	name := strings.TrimSpace(f.name.Value())
	if name == "" {
		return m.setShareFormError(errors.New("share name is required"))
	}
	if _, err := policy.NormalizeShare(policy.Share{Name: name, Source: canon, Mode: f.mode}); err != nil {
		return m.setShareFormError(err)
	}
	existing := m.snapshot.Policy.Shares
	for _, s := range existing {
		if s.Name == name {
			return m.setShareFormError(fmt.Errorf("duplicate share name %q", name))
		}
	}
	for _, s := range existing {
		if s.Source == canon {
			return m.setShareFormError(fmt.Errorf("duplicate share source %q", canon))
		}
	}
	if len(existing) >= policy.MaxShares {
		return m.setShareFormError(fmt.Errorf("limit of %d shares reached", policy.MaxShares))
	}
	f.err = ""
	m.fsForm = nil
	if policy.IsCWDSource(canon) {
		m.pendingShareDir = ""
	} else {
		m.pendingShareDir = canon
	}
	return m.launchMutation("fs", "addShare", "add share "+name,
		protocol.MethodAddShare,
		protocol.AddShareParams{Name: name, Source: canon, Mode: f.mode},
		false)
}

func (m *policyModel) toggleShareMode() tea.Cmd {
	if m.busy["fs"] {
		m.statusMsg = "filesystem request in progress; mode change disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot change share mode: snapshot not loaded"
		m.statusMsg = "mode change blocked"
		return nil
	}
	shares := m.snapshot.Policy.Shares
	if len(shares) == 0 {
		m.statusMsg = "no filesystem share selected"
		return nil
	}
	m.fsSel = clampIndex(m.fsSel, len(shares))
	s := shares[m.fsSel]
	target := policy.RW
	if s.Mode == policy.RW {
		target = policy.RO
	}
	c := newConfirm(confirmShareMode, "Change filesystem share mode",
		fmt.Sprintf("Change share %q from %s to %s?", s.Name, s.Mode, target),
		fmt.Sprintf("Guest processes holding files under /mnt/omp/%s may be killed.", s.Name),
		"The change is applied immediately to the running VM when it is running.")
	c.name = s.Name
	c.targetMode = target
	m.confirm = c
	return nil
}

func (m *policyModel) confirmRemoveShare() tea.Cmd {
	if m.busy["fs"] {
		m.statusMsg = "filesystem request in progress; remove disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot remove share: snapshot not loaded"
		m.statusMsg = "remove blocked"
		return nil
	}
	shares := m.snapshot.Policy.Shares
	if len(shares) == 0 {
		m.statusMsg = "no filesystem share selected"
		return nil
	}
	m.fsSel = clampIndex(m.fsSel, len(shares))
	s := shares[m.fsSel]
	c := newConfirm(confirmShareRemove, "Remove filesystem share",
		fmt.Sprintf("Remove share %q?", s.Name),
		"Host source: "+s.Source,
		fmt.Sprintf("Guest path /mnt/omp/%s will disappear. Guest processes holding it may be killed.", s.Name))
	c.name = s.Name
	c.source = s.Source
	m.confirm = c
	return nil
}

// ---------------------------------------------------------------------------
// Network tab

func (m *policyModel) openNetworkForm() tea.Cmd {
	if m.busy["net"] {
		m.statusMsg = "network request in progress; add disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot add network rule: policy snapshot not loaded yet"
		m.statusMsg = "add rule blocked"
		return nil
	}
	if len(m.snapshot.Policy.Network) >= policy.MaxNetRules {
		err := fmt.Errorf("cannot add network rule: limit %d reached", policy.MaxNetRules)
		m.actionErr = err.Error()
		m.statusMsg = "add rule blocked"
		return nil
	}
	form, cmd := newNetworkForm(m.width)
	m.netForm = form
	m.statusMsg = "add network rule"
	return cmd
}

func (m *policyModel) openEditNetworkForm() tea.Cmd {
	if m.busy["net"] {
		m.statusMsg = "network request in progress; edit disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot edit network rule: policy snapshot not loaded yet"
		m.statusMsg = "edit rule blocked"
		return nil
	}
	rules := m.snapshot.Policy.Network
	if len(rules) == 0 {
		m.statusMsg = "no network rule selected"
		return nil
	}
	m.netSel = clampIndex(m.netSel, len(rules))
	form, cmd := newNetworkEditForm(m.width, rules[m.netSel])
	m.netForm = form
	m.statusMsg = "edit network rule"
	return cmd
}

func (m *policyModel) handleNetFormKey(msg tea.KeyMsg) tea.Cmd {
	f := m.netForm
	key := msg.String()
	if formQuitKey(key, f.focus >= 2) {
		return m.quit()
	}
	if key == "ctrl+c" {
		return m.quit()
	}
	switch key {
	case "esc":
		m.netForm = nil
		m.statusMsg = f.verb() + " network rule cancelled"
		return nil
	case "ctrl+a":
		f.toggleAction()
		return nil
	case "ctrl+t":
		f.toggleKind()
		return nil
	case "tab", "down":
		return f.moveFocus(1)
	case "shift+tab", "up":
		return f.moveFocus(-1)
	case "enter":
		return m.submitNetworkForm()
	default:
		switch f.focus {
		case 0:
			if isSpaceKey(key) || key == "left" || key == "right" {
				f.toggleAction()
			}
			return nil
		case 1:
			if isSpaceKey(key) || key == "left" || key == "right" {
				f.toggleKind()
			}
			return nil
		}
		var cmd tea.Cmd
		if f.focus == 2 {
			f.target, cmd = f.target.Update(msg)
		} else {
			f.ports, cmd = f.ports.Update(msg)
		}
		return cmd
	}
}

func (m *policyModel) setNetFormError(err error) tea.Cmd {
	verb := "add"
	if m.netForm != nil {
		m.netForm.err = err.Error()
		verb = m.netForm.verb()
	}
	m.actionErr = verb + " network rule: " + err.Error()
	m.statusMsg = "validation failed"
	return nil
}

func (m *policyModel) submitNetworkForm() tea.Cmd {
	f := m.netForm
	if f == nil {
		return nil
	}
	if m.busy["net"] {
		m.statusMsg = "network request in progress; wait for it"
		return nil
	}
	if !m.hasSnapshot {
		return m.setNetFormError(errors.New("policy snapshot not loaded yet"))
	}
	f.err = ""
	target := strings.TrimSpace(f.target.Value())
	if target == "" {
		if f.isNetwork {
			return m.setNetFormError(errors.New("network target is required"))
		}
		return m.setNetFormError(errors.New("host target is required"))
	}
	ports, portRanges, err := policy.ParsePortRanges(f.ports.Value())
	if err != nil {
		return m.setNetFormError(err)
	}
	rule := policy.NetworkRule{Action: f.action, Ports: ports, PortRanges: portRanges}
	if f.isNetwork {
		rule.CIDR = target
	} else {
		rule.Host = target
	}
	norm, err := policy.NormalizeNetworkRule(rule)
	if err != nil {
		return m.setNetFormError(err)
	}
	if f.editID != "" {
		if norm.ID == f.editID {
			m.netForm = nil
			m.actionErr = ""
			m.statusMsg = "network rule unchanged"
			return nil
		}
		for _, existing := range m.snapshot.Policy.Network {
			if existing.ID != f.editID && existing.ID == norm.ID {
				return m.setNetFormError(errors.New("network rule already exists"))
			}
		}
		label := fmt.Sprintf("edit network %s rule %s", norm.Action, target)
		m.netForm = nil
		return m.launchMutation("net", "updateNetworkRule", label,
			protocol.MethodUpdateNetworkRule,
			protocol.UpdateNetworkRuleParams{ID: f.editID, Action: norm.Action, Host: norm.Host, CIDR: norm.CIDR, Ports: norm.Ports, PortRanges: norm.PortRanges},
			false)
	}
	for _, existing := range m.snapshot.Policy.Network {
		if existing.ID == norm.ID {
			m.netForm = nil
			m.actionErr = ""
			m.statusMsg = "network rule already exists; no change"
			return nil
		}
	}
	if len(m.snapshot.Policy.Network) >= policy.MaxNetRules {
		return m.setNetFormError(fmt.Errorf("limit of %d network rules reached", policy.MaxNetRules))
	}
	label := fmt.Sprintf("add network %s rule %s", norm.Action, target)
	m.netForm = nil
	return m.launchMutation("net", "addNetworkRule", label,
		protocol.MethodAddNetworkRule,
		protocol.AddNetworkRuleParams{Action: norm.Action, Host: norm.Host, CIDR: norm.CIDR, Ports: norm.Ports, PortRanges: norm.PortRanges},
		false)
}

func (m *policyModel) confirmRemoveNetwork() tea.Cmd {
	if m.busy["net"] {
		m.statusMsg = "network request in progress; remove disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot remove network rule: snapshot not loaded"
		m.statusMsg = "remove blocked"
		return nil
	}
	rules := m.snapshot.Policy.Network
	if len(rules) == 0 {
		m.statusMsg = "no network rule selected"
		return nil
	}
	m.netSel = clampIndex(m.netSel, len(rules))
	r := rules[m.netSel]
	action := string(r.Action)
	if action == "" {
		action = string(policy.NetworkAllow)
	}
	target := r.Host
	kind := "host"
	if r.CIDR != "" {
		target = r.CIDR
		kind = "network"
	}
	desc := fmt.Sprintf("%s %s %s", action, kind, target)
	c := newConfirm(confirmNetworkRemove, "Remove network rule",
		fmt.Sprintf("Remove network rule %s ports %s?", desc, r.PortsString()),
		"Any active flows allowed only by this rule will be closed immediately.",
		"The VM keeps running; other rules stay active.")
	c.id = r.ID
	c.desc = desc
	m.confirm = c
	return nil
}

// ---------------------------------------------------------------------------
// USB tab

type usbRow struct {
	present      bool
	presentRule  bool
	port         string
	ruleID       string
	vendor       string
	product      string
	serial       string
	productName  string
	manufacturer string
	hid          bool
	storage      bool
	mounted      bool
	authorized   bool
	attached     bool
	state        string
	errText      string
}

func usbRowsFromSnapshot(snap *protocol.Snapshot) []usbRow {
	rows := make([]usbRow, 0, len(snap.USBDevices))
	for _, d := range snap.USBDevices {
		state := strings.TrimSpace(d.State)
		if state == "" {
			switch {
			case !d.Present && d.Authorized:
				state = "allowed, absent"
			case d.Present && d.Attached:
				state = "attached"
			case d.Present && d.Authorized:
				state = "allowed"
			case d.Present:
				state = "not allowed"
			default:
				state = "allowed, absent"
			}
		}
		rows = append(rows, usbRow{
			present:      d.Present,
			presentRule:  d.PresentRule,
			port:         d.Port,
			ruleID:       d.RuleID,
			vendor:       d.Vendor,
			product:      d.Product,
			serial:       d.Serial,
			productName:  d.ProductName,
			manufacturer: d.Manufacturer,
			hid:          d.HID,
			storage:      d.Storage,
			mounted:      d.Mounted,
			authorized:   d.Authorized,
			attached:     d.Attached,
			state:        state,
			errText:      d.Error,
		})
	}
	return rows
}

func usbDescription(row usbRow) string {
	desc := fmt.Sprintf("%s:%s serial=%s port=%s", dash(row.vendor), dash(row.product), dash(row.serial), dash(row.port))
	if row.productName != "" || row.manufacturer != "" {
		desc += fmt.Sprintf(" (%s / %s)", dash(row.manufacturer), dash(row.productName))
	}
	return desc
}

func (m *policyModel) toggleUSB() tea.Cmd {
	if m.busy["usb"] {
		m.statusMsg = "USB request in progress; toggle disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot change USB authorization: snapshot not loaded"
		m.statusMsg = "USB toggle blocked"
		return nil
	}
	rows := usbRowsFromSnapshot(&m.snapshot)
	if len(rows) == 0 {
		m.statusMsg = "no USB device or rule selected"
		return nil
	}
	m.usbSel = clampIndex(m.usbSel, len(rows))
	row := rows[m.usbSel]
	selector := protocol.USBSelector{
		Vendor:  row.vendor,
		Product: row.product,
		Serial:  row.serial,
		Port:    row.port,
	}
	if row.present && !row.authorized {
		if row.hid || (row.storage && row.mounted) || row.mounted {
			lines := []string{fmt.Sprintf("Authorize USB device %s?", usbDescription(row))}
			if row.hid {
				lines = append(lines, "Risk: this is a HID/input device. Authorizing gives the guest direct access and the host may lose control of this device until you revoke it.")
			}
			if row.mounted || (row.storage && row.mounted) {
				lines = append(lines, "Risk: this storage device has a mounted host filesystem. Authorizing gives the guest direct access and the host may lose access to the mounted filesystem until you revoke it.")
			}
			lines = append(lines, "This confirmation starts at No and is never preselected.")
			c := newConfirm(confirmUSBAdd, "Authorize risky USB device", lines...)
			c.selector = selector
			c.desc = usbDescription(row)
			m.confirm = c
			return nil
		}
		return m.launchMutation("usb", "authorizeUsb", "authorize USB "+usbDescription(row),
			protocol.MethodAuthorizeUSB, selector, false)
	}
	if row.authorized {
		label := "revoke USB rule " + usbDescription(row)
		if row.present {
			label = "revoke USB " + usbDescription(row)
		}
		return m.launchMutation("usb", "revokeUsb", label,
			protocol.MethodRevokeUSB, selector, false)
	}
	m.statusMsg = "selected USB error row has no authorization rule to toggle"
	return nil
}

// ---------------------------------------------------------------------------
// Status tab

func (m *policyModel) statusStartStop() tea.Cmd {
	if m.busy["vm"] {
		m.statusMsg = "VM request in progress; start/stop disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot change VM state: snapshot not loaded"
		m.statusMsg = "VM action blocked"
		return nil
	}
	switch m.snapshot.VMState {
	case protocol.StateRunning:
		c := newConfirm(confirmVMStop, "Stop VM",
			fmt.Sprintf("Stop the VM for instance %q?", m.name),
			"Running guest processes and mounts will be shut down.")
		c.name = m.name
		m.confirm = c
		return nil
	case protocol.StateStarting, protocol.StateStopping:
		m.statusMsg = "VM is " + m.snapshot.VMState + "; wait for it to finish"
		return nil
	default:
		return m.launchMutation("vm", "startVM", "start VM "+m.name,
			protocol.MethodStart, nil, false)
	}
}

func (m *policyModel) statusAttach() tea.Cmd {
	if m.busy["vm"] {
		m.statusMsg = "VM request in progress; attach disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot attach: snapshot not loaded"
		m.statusMsg = "attach blocked"
		return nil
	}
	switch m.snapshot.VMState {
	case protocol.StateRunning:
		if !m.snapshot.Reconciled {
			m.actionErr = "cannot attach: VM is not reconciled yet"
			m.statusMsg = "attach blocked"
			return nil
		}
		return attachExecCmd(m.name)
	case protocol.StateStarting, protocol.StateStopping:
		m.actionErr = "cannot attach while VM is " + m.snapshot.VMState
		m.statusMsg = "attach blocked"
		return nil
	default:
		return m.launchMutation("vm", "startVM", "start VM "+m.name+" for attach",
			protocol.MethodStart, nil, true)
	}
}

// ---------------------------------------------------------------------------
// Mutations

func requestTimeout(method protocol.Method) time.Duration {
	switch method {
	case protocol.MethodStart:
		return startRequestTimeout
	case protocol.MethodStop:
		return stopRequestTimeout
	default:
		return mutationTimeout
	}
}

func (m *policyModel) launchMutation(class, tag, label string, method protocol.Method, params any, thenAttach bool) tea.Cmd {
	if m.client == nil {
		m.actionErr = label + ": control connection is closed"
		m.statusMsg = label + " failed"
		return nil
	}
	if m.busy[class] {
		m.statusMsg = class + " request in progress; wait for it to finish"
		return nil
	}
	m.busy[class] = true
	m.actionErr = ""
	m.statusMsg = label + " ..."
	client := m.client
	timeout := requestTimeout(method)
	return policyRequestCmd(client, class, tag, label, method, params, timeout, thenAttach)
}

func policyRequestCmd(client *control.Client, class, tag, label string, method protocol.Method, params any, timeout time.Duration, thenAttach bool) tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()
		if timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout+5*time.Second)
			defer cancel()
		}
		resp, err := client.Request(ctx, method, params, timeout)
		return policyMutationMsg{
			class: class, tag: tag, label: label, resp: resp, err: err, thenAttach: thenAttach,
		}
	}
}

func (m *policyModel) handleConfirmKey(msg tea.KeyMsg) tea.Cmd {
	c := m.confirm
	key := msg.String()
	switch key {
	case "q":
		return m.quit()
	case "esc", "n", "N":
		m.confirm = nil
		m.statusMsg = "cancelled"
		return nil
	case "y", "Y":
		c.yes = true
		return m.applyConfirm()
	case "left", "right", "tab", "shift+tab":
		c.yes = !c.yes
		return nil
	case "enter":
		if !c.yes {
			m.confirm = nil
			m.statusMsg = "cancelled (No selected)"
			return nil
		}
		return m.applyConfirm()
	default:
		if isSpaceKey(key) {
			c.yes = !c.yes
		}
	}
	return nil
}

func (m *policyModel) applyConfirm() tea.Cmd {
	c := m.confirm
	if c == nil {
		return nil
	}
	m.confirm = nil
	switch c.kind {
	case confirmShareMode:
		return m.launchMutation("fs", "setShareMode",
			fmt.Sprintf("change share %s to %s", c.name, c.targetMode),
			protocol.MethodSetShareMode,
			protocol.SetShareModeParams{Name: c.name, Mode: c.targetMode},
			false)
	case confirmShareRemove:
		return m.launchMutation("fs", "removeShare", "remove share "+c.name,
			protocol.MethodRemoveShare,
			protocol.RemoveShareParams{Name: c.name},
			false)
	case confirmNetworkRemove:
		label := "remove network rule"
		if c.desc != "" {
			label += " " + c.desc
		}
		return m.launchMutation("net", "removeNetworkRule", label,
			protocol.MethodRemoveNetRule,
			protocol.RemoveNetworkRuleParams{ID: c.id},
			false)
	case confirmPortForwardRemove:
		label := "remove port forward"
		if c.desc != "" {
			label += " " + c.desc
		}
		return m.launchMutation("net", "removePortForward", label,
			protocol.MethodRemovePortForward,
			protocol.RemovePortForwardParams{ID: c.id},
			false)
	case confirmUSBAdd:
		return m.launchMutation("usb", "authorizeUsb", "authorize USB "+c.desc,
			protocol.MethodAuthorizeUSB, c.selector, false)
	case confirmVMStop:
		name := c.name
		if name == "" {
			name = m.name
		}
		return m.launchMutation("vm", "stopVM", "stop VM "+name,
			protocol.MethodStop, nil, false)
	case confirmApplyPreset:
		return m.launchMutation("preset", "applyPreset", "apply preset "+c.presetName,
			protocol.MethodApplyPolicy,
			protocol.ApplyPolicyParams{Policy: c.presetPolicy},
			false)
	case confirmPresetDelete:
		return m.deletePreset(c.presetName)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Rendering

func (m *policyModel) view() string {
	width, height := defaultSize(m.width, m.height)
	innerWidth := frameInnerWidth(width)
	modal := m.help || m.confirm != nil || m.fsForm != nil || m.netForm != nil || m.forwardForm != nil || m.presetForm != nil
	var top []string
	if !modal {
		top = m.tabBar()
		if m.tab == 1 {
			top = append(top, m.networkSectionBar(innerWidth)...)
		}
	}
	status := m.bottomLines(innerWidth)
	actions := m.actionButtons()
	capacity := menuBodyRows(width, height, top, status, actions)
	var body []string
	switch {
	case m.help:
		body = wrapPlainLines(policyHelpLines(), innerWidth)
	case m.confirm != nil:
		body = m.confirm.render(innerWidth)
	case m.fsForm != nil:
		m.fsForm.setWidth(innerWidth)
		body = m.fsForm.render(innerWidth, capacity)
	case m.netForm != nil:
		m.netForm.setWidth(innerWidth)
		body = m.netForm.render(innerWidth, capacity)
	case m.forwardForm != nil:
		m.forwardForm.setWidth(innerWidth)
		body = m.forwardForm.render(innerWidth, capacity)
	case m.presetForm != nil:
		m.presetForm.setWidth(innerWidth)
		body = m.presetForm.render(innerWidth, m.snapshot.Policy, capacity)
	default:
		switch m.tab {
		case 0:
			body = m.filesystemBody(innerWidth, capacity)
		case 1:
			if m.networkSection == 1 {
				body = m.portForwardBody(innerWidth, capacity)
			} else {
				body = m.networkBody(innerWidth, capacity)
			}
		case 2:
			body = m.usbBody(innerWidth, capacity)
		case 3:
			body = m.statusBody(innerWidth, capacity)
		case 4:
			body = m.presetsBody(innerWidth, capacity)
		}
	}
	return composeFramedMenu(width, height, m.frameTitle(), top, body, status, actions)
}

func (m *policyModel) frameTitle() string {
	vm := "loading"
	gen := "-"
	errs := 0
	if m.hasSnapshot {
		vm = m.snapshot.VMState
		if vm == "" {
			vm = "unknown"
		}
		gen = fmt.Sprint(m.snapshot.Generation)
		errs = snapshotErrorCount(m.snapshot)
	}
	vmStyle := styleStateStopped
	switch vm {
	case "running":
		vmStyle = styleStateRunning
	case "starting", "stopping":
		vmStyle = styleStateBusy
	}
	errStyle := styleHint
	if errs > 0 {
		errStyle = styleError
	}
	title := styleIconMagenta.Render(iconSatellite) + " " +
		styleBrand.Render("OMP//SANDBOX") +
		styleTitleSep.Render(" › ") +
		styleTitleBar.Render(fmt.Sprintf("policy instance=%s", m.name)) + " " +
		vmStyle.Render("vm="+vm) + " " +
		styleHint.Render("gen="+gen) + " " +
		errStyle.Render(fmt.Sprintf("errors=%d", errs))
	return title
}

func (m *policyModel) tabBar() []string {
	width := frameInnerWidth(m.width)
	if width <= 0 {
		width = 76
	}
	type tabSpec struct {
		label string
		short string
		icon  string
		style lipgloss.Style
	}
	tabs := []tabSpec{
		{label: "Filesystem", short: "FS", icon: iconFiles, style: styleIconCyan},
		{label: "Network", short: "Net", icon: iconNetwork, style: styleIconAmber},
		{label: "USB", short: "USB", icon: iconUSB, style: styleIconMagenta},
		{label: "Status", short: "Status", icon: iconStatus, style: styleIconNeon},
		{label: "Presets", short: "Presets", icon: iconPreset, style: styleIconLavender},
	}
	busyByTab := []string{"fs", "net", "usb", "vm", "preset"}
	parts := make([]string, 0, len(tabs))
	for i, tab := range tabs {
		busyMark := ""
		if m.busy[busyByTab[i]] {
			busyMark = "*"
		}
		label := tab.short
		if width >= 64 && i == m.tab {
			label = tab.label
		}
		marker := " "
		style := styleTabInactive
		if i == m.tab {
			marker = ">"
			style = styleTabActive
		}
		part := fmt.Sprintf("%s%d ", marker, i+1) + tab.style.Render(tab.icon) + style.Render(label+busyMark)
		parts = append(parts, part)
	}
	if width < 64 {
		// At narrow widths, use the numeric shortcuts directly. This keeps all
		// five destinations visible without relying on truncated labels.
		parts = nil
		for i := range tabs {
			busyMark := ""
			if m.busy[busyByTab[i]] {
				busyMark = "*"
			}
			marker := " "
			style := styleTabInactive
			if i == m.tab {
				marker = ">"
				style = styleTabActive
			}
			parts = append(parts, style.Render(fmt.Sprintf("%s%d%s", marker, i+1, busyMark)))
		}
	}
	return []string{strings.Join(parts, " ")}
}

func (m *policyModel) actionButtons() []actionButton {
	if m.help {
		return helpActionButtons()
	}
	if m.confirm != nil {
		return confirmActionButtons()
	}
	if m.fsForm != nil {
		f := m.fsForm
		if f.focus == 0 {
			hasEntries := f.browser != nil && len(f.browser.entries) > 0
			hiddenLabel := "Show hidden"
			if f.browser != nil && f.browser.showHidden {
				hiddenLabel = "Hide hidden"
			}
			cwdLabel := "Use CWD"
			if f.useCWD {
				cwdLabel = "Use Dir"
			}
			return []actionButton{
				{Key: "Up/Down", Label: "Navigate", Enabled: hasEntries},
				{Key: "Enter", Label: "Open Dir", Enabled: hasEntries},
				{Key: "Backspace", Label: "Parent", Enabled: f.browser != nil && f.browser.dir != "/"},
				{Key: ".", Label: hiddenLabel, Enabled: f.browser != nil},
				{Key: "c", Label: cwdLabel, Enabled: true},
				{Key: "Tab", Label: "Use & Next", Enabled: true},
				{Key: "Ctrl+T", Label: "Mode", Enabled: true},
				{Key: "Esc", Label: "Cancel", Enabled: true},
				{Key: "Ctrl+C", Label: "Quit", Enabled: true},
			}
		}
		return []actionButton{
			{Key: "Tab", Label: "Next", Enabled: true},
			{Key: "Shift+Tab", Label: "Prev", Enabled: true},
			{Key: "Ctrl+T", Label: "Mode", Enabled: true},
			{Key: "Enter", Label: "Add", Enabled: true},
			{Key: "Esc", Label: "Cancel", Enabled: true},
			{Key: "Ctrl+C", Label: "Quit", Enabled: true},
		}
	}
	if m.forwardForm != nil {
		submit := "Add"
		if m.forwardForm.editID != "" {
			submit = "Edit"
		}
		return []actionButton{
			{Key: "Tab", Label: "Next", Enabled: true},
			{Key: "Shift+Tab", Label: "Prev", Enabled: true},
			{Key: "Enter", Label: submit, Enabled: true},
			{Key: "Esc", Label: "Cancel", Enabled: true},
			{Key: "Ctrl+C", Label: "Quit", Enabled: true},
		}
	}
	if m.netForm != nil {
		submit := "Add"
		if m.netForm.editID != "" {
			submit = "Edit"
		}
		return []actionButton{
			{Key: "Tab", Label: "Next", Enabled: true},
			{Key: "Shift+Tab", Label: "Prev", Enabled: true},
			{Key: "Ctrl+A", Label: "Action", Enabled: true},
			{Key: "Ctrl+T", Label: "Kind", Enabled: true},
			{Key: "Enter", Label: submit, Enabled: true},
			{Key: "Esc", Label: "Cancel", Enabled: true},
			{Key: "Ctrl+C", Label: "Quit", Enabled: true},
		}
	}
	if m.presetForm != nil {
		return []actionButton{
			{Key: "Tab", Label: "Next", Enabled: true},
			{Key: "Shift+Tab", Label: "Prev", Enabled: true},
			{Key: "Enter", Label: "Save Preset", Enabled: true},
			{Key: "Esc", Label: "Cancel", Enabled: true},
			{Key: "Ctrl+C", Label: "Quit", Enabled: true},
		}
	}

	hasSnap := m.hasSnapshot
	fsBusy := m.busy["fs"]
	netBusy := m.busy["net"]
	usbBusy := m.busy["usb"]
	vmBusy := m.busy["vm"]
	var actions []actionButton
	switch m.tab {
	case 0:
		shares := 0
		if hasSnap {
			shares = len(m.snapshot.Policy.Shares)
		}
		actions = []actionButton{
			{Key: "Up/Down", Label: "Select", Enabled: shares > 0},
			{Key: "a", Label: "Add", Enabled: hasSnap && !fsBusy},
			{Key: "m", Label: "Mode", Enabled: shares > 0 && !fsBusy},
			{Key: "d", Label: "Remove", Enabled: shares > 0 && !fsBusy},
			{Key: "r", Label: "Refresh", Enabled: !m.snapInFlight},
		}
	case 1:
		if m.networkSection == 1 {
			forwards := 0
			if hasSnap {
				forwards = len(m.snapshot.Policy.PortForwards)
			}
			actions = []actionButton{
				{Key: "Up/Down", Label: "Select", Enabled: forwards > 0},
				{Key: "a", Label: "Add", Enabled: hasSnap && !netBusy},
				{Key: "Enter", Label: "Edit", Enabled: forwards > 0 && !netBusy},
				{Key: "d", Label: "Remove", Enabled: forwards > 0 && !netBusy},
				{Key: "Left/Right", Label: "Section", Enabled: true},
				{Key: "r", Label: "Refresh", Enabled: !m.snapInFlight},
			}
			break
		}
		rules := 0
		if hasSnap {
			rules = len(m.snapshot.Policy.Network)
		}
		actions = []actionButton{
			{Key: "Up/Down", Label: "Select", Enabled: rules > 0},
			{Key: "a", Label: "Add", Enabled: hasSnap && !netBusy},
			{Key: "Enter", Label: "Edit", Enabled: rules > 0 && !netBusy},
			{Key: "d", Label: "Remove", Enabled: rules > 0 && !netBusy},
			{Key: "Left/Right", Label: "Section", Enabled: true},
			{Key: "r", Label: "Refresh", Enabled: !m.snapInFlight},
		}
	case 2:
		rows := 0
		if hasSnap {
			rows = len(usbRowsFromSnapshot(&m.snapshot))
		}
		actions = []actionButton{
			{Key: "Up/Down", Label: "Select", Enabled: rows > 0},
			{Key: "Space", Label: "Authorize/Revoke", Enabled: rows > 0 && !usbBusy},
			{Key: "r", Label: "Rescan", Enabled: !usbBusy && !m.usbScanInFlight},
		}
	case 3:
		startStop := "Start/Stop VM"
		if hasSnap {
			switch m.snapshot.VMState {
			case protocol.StateRunning:
				startStop = "Stop VM"
			case protocol.StateStopped, "":
				startStop = "Start VM"
			}
		}
		actions = []actionButton{
			{Key: "Up/Down", Label: "Scroll", Enabled: hasSnap},
			{Key: "PgUp/PgDn", Label: "Page", Enabled: hasSnap},
			{Key: "s", Label: startStop, Enabled: hasSnap && !vmBusy},
			{Key: "o", Label: "Attach", Enabled: hasSnap && !vmBusy},
			{Key: "r", Label: "Refresh", Enabled: !m.snapInFlight},
		}
	case 4:
		presetCustom := false
		if p, ok := m.selectedPreset(); ok && !p.Builtin {
			presetCustom = true
		}
		actions = []actionButton{
			{Key: "Up/Down", Label: "Select", Enabled: len(m.presets) > 0},
			{Key: "Enter", Label: "Apply", Enabled: hasSnap && len(m.presets) > 0 && !m.anyBusy()},
			{Key: "s", Label: "Save Current", Enabled: hasSnap && !m.anyBusy()},
			{Key: "d", Label: "Delete", Enabled: presetCustom && !m.anyBusy()},
			{Key: "r", Label: "Refresh", Enabled: !m.anyBusy()},
		}
	}
	actions = append(actions, actionButton{Key: "Tab/Shift+Tab", Label: "Tabs", Enabled: true})
	actions = append(actions, actionButton{Key: "Esc", Label: "Back", Enabled: m.fromManager && !m.anyBusy()})
	actions = append(actions,
		actionButton{Key: "?", Label: "Help", Enabled: true},
		actionButton{Key: "q", Label: "Quit", Enabled: true},
	)
	return actions
}

func (m *policyModel) bottomLines(width int) []string {
	var lines []string
	if busy := busyStatusLine(m.busy); busy != "" {
		lines = append(lines, wrapStyled(busy, width, styleStatus)...)
	}
	if m.statusMsg != "" {
		lines = append(lines, wrapStyled("● status: "+m.statusMsg, width, styleStatus)...)
	}
	if m.actionErr != "" {
		lines = append(lines, wrapStyled("✖ ERROR: "+m.actionErr, width, styleError)...)
	}
	if m.connErr != "" {
		lines = append(lines, wrapStyled("✖ connection: "+m.connErr, width, styleError)...)
	}
	if m.hasSnapshot && strings.TrimSpace(m.snapshot.Error) != "" {
		lines = append(lines, wrapStyled("✖ supervisor: "+m.snapshot.Error, width, styleError)...)
	}
	if m.fsForm == nil && m.netForm == nil && m.forwardForm == nil && m.confirm == nil && !m.help && m.hasSnapshot {
		switch m.tab {
		case 0:
			shares := m.snapshot.Policy.Shares
			if len(shares) > 0 {
				idx := clampIndex(m.fsSel, len(shares))
				s := shares[idx]
				if item := itemFor(m.snapshot.Items, "filesystem", s.ID, s.Name); item != nil && strings.TrimSpace(item.Error) != "" {
					lines = append(lines, wrapStyled(fmt.Sprintf("✖ selected share error (%s): %s", s.Name, item.Error), width, styleError)...)
				}
			}
		case 1:
			if m.networkSection == 1 {
				forwards := m.snapshot.Policy.PortForwards
				if len(forwards) > 0 {
					idx := clampIndex(m.forwardSel, len(forwards))
					f := forwards[idx]
					if item := itemFor(m.snapshot.Items, "port_forward", f.ID, ""); item != nil && strings.TrimSpace(item.Error) != "" {
						lines = append(lines, wrapStyled(fmt.Sprintf("✖ selected port forward error: %s", item.Error), width, styleError)...)
					}
				}
			} else {
				rules := m.snapshot.Policy.Network
				if len(rules) > 0 {
					idx := clampIndex(m.netSel, len(rules))
					r := rules[idx]
					if item := itemFor(m.snapshot.Items, "network", r.ID, ""); item != nil && strings.TrimSpace(item.Error) != "" {
						lines = append(lines, wrapStyled(fmt.Sprintf("✖ selected network rule error: %s", item.Error), width, styleError)...)
					}
				}
			}
		case 2:
			rows := usbRowsFromSnapshot(&m.snapshot)
			if len(rows) > 0 {
				idx := clampIndex(m.usbSel, len(rows))
				if strings.TrimSpace(rows[idx].errText) != "" {
					lines = append(lines, wrapStyled(fmt.Sprintf("✖ selected USB error: %s", rows[idx].errText), width, styleError)...)
				}
			}
		}
	}
	return lines
}

func (m *policyModel) filesystemBody(width, capacity int) []string {
	if !m.hasSnapshot {
		return []string{styleInfo.Render("Waiting for policy snapshot ...")}
	}
	shares := m.snapshot.Policy.Shares
	type fsLine struct {
		content string
		line2   string
	}
	var rows []fsLine
	desiredNames := make(map[string]bool, len(shares))
	for _, s := range shares {
		desiredNames[s.Name] = true
		state := "pending"
		errText := ""
		if item := itemFor(m.snapshot.Items, "filesystem", s.ID, ""); item != nil {
			if item.State != "" {
				state = item.State
			}
			errText = item.Error
		}
		content := fmt.Sprintf("%s %s %s", padRight(s.Name, 14), padRight(string(s.Mode), 8), state)
		if strings.TrimSpace(errText) != "" {
			content += " ! " + sanitize(errText)
		}
		line2 := fmt.Sprintf("    guest /mnt/omp/%s  source %s", s.Name, s.Source)
		rows = append(rows, fsLine{content: content, line2: line2})
	}
	// Show revocations in progress or failed revocations for shares that are no
	// longer desired. They stay visible until the host reports the backend gone.
	for _, it := range m.snapshot.Items {
		if it.Kind != "filesystem" || desiredNames[it.Name] {
			continue
		}
		name := it.Name
		if name == "" {
			name = it.ID
		}
		state := it.State
		if state == "" {
			state = "revoking"
		}
		content := fmt.Sprintf("%s %s %s", padRight(name, 14), padRight("removed", 8), state)
		if strings.TrimSpace(it.Error) != "" {
			content += " ! " + sanitize(it.Error)
		}
		actual := it.Actual
		if actual == "" {
			actual = it.Desired
		}
		rows = append(rows, fsLine{content: content, line2: "    actual " + actual})
	}
	if len(rows) == 0 {
		return []string{styleHint.Render("No filesystem shares. Press a to add one.")}
	}
	m.fsSel = clampIndex(m.fsSel, len(shares))
	header := "  " + padRight("NAME", 14) + " " + padRight("MODE", 8) + " " + "STATE"
	rowsCap := (capacity - 1) / 2
	if rowsCap < 1 {
		rowsCap = 1
	}
	selectable := m.fsSel
	if selectable >= len(rows) {
		selectable = len(rows) - 1
	}
	start, end := window(len(rows), selectable, rowsCap)
	header += fmt.Sprintf("  [%d-%d of %d]", start+1, end, len(rows))
	out := []string{styleColumnHeader.Render(padANSI(truncateLine(header, width), width))}
	for i := start; i < end; i++ {
		marker := " "
		if i < len(shares) && i == m.fsSel {
			marker = ">"
		} else if i >= len(shares) {
			marker = "!"
		}
		line1 := truncateLine(marker+" "+rows[i].content, width)
		if i < len(shares) && i == m.fsSel {
			line1 = highlightRow(line1, width)
		}
		out = append(out, line1, styleHint.Render(truncateLine(rows[i].line2, width)))
	}
	return out
}

func (m *policyModel) networkSectionBar(width int) []string {
	firewall := iconNetwork + " Firewall "
	forwards := iconBolt + " Local port forwards "
	firewallStyle, forwardStyle := styleTabInactive, styleTabInactive
	if m.networkSection == 0 {
		firewallStyle = styleTabActive
	} else {
		forwardStyle = styleTabActive
	}
	prefix, suffix := "", ""
	if width >= 72 {
		prefix = "Network  "
		suffix = "  Left/Right"
	}
	line := styleTabInactive.Render(prefix) +
		firewallStyle.Render(firewall) +
		styleTabInactive.Render(" ") +
		forwardStyle.Render(forwards) +
		styleHint.Render(suffix)
	return []string{truncateLine(line, width)}
}

func (m *policyModel) networkBody(width, capacity int) []string {
	if !m.hasSnapshot {
		return []string{styleInfo.Render("Waiting for policy snapshot ...")}
	}
	rules := m.snapshot.Policy.Network
	lines := []string{styleInfo.Render(fmt.Sprintf("Total active flows: %d", m.snapshot.ActiveFlows))}
	if len(rules) == 0 {
		lines = append(lines, styleHint.Render("No network rules. Press a to add an allow or deny rule."))
		return lines
	}
	m.netSel = clampIndex(m.netSel, len(rules))
	rowsCap := capacity - 2
	if rowsCap < 1 {
		rowsCap = 1
	}
	start, end := window(len(rules), m.netSel, rowsCap)
	header := "  " + padRight("ACT", 5) + " " + padRight("KIND", 7) + " " +
		padRight("TARGET", 22) + " " + padRight("PORTS", 14) + " " +
		padRight("FLOW", 4) + " " + "STATE"
	header += fmt.Sprintf("  [%d-%d of %d]", start+1, end, len(rules))
	lines = append(lines, styleColumnHeader.Render(padANSI(truncateLine(header, width), width)))
	for i := start; i < end; i++ {
		r := rules[i]
		action := string(r.Action)
		if action == "" {
			action = string(policy.NetworkAllow)
		}
		kind := "host"
		target := r.Host
		if r.CIDR != "" {
			kind = "network"
			target = r.CIDR
		}
		state := "pending"
		flows := 0
		errText := ""
		if item := itemFor(m.snapshot.Items, "network", r.ID, ""); item != nil {
			if item.State != "" {
				state = item.State
			}
			flows = item.Flows
			errText = item.Error
		}
		marker := " "
		if i == m.netSel {
			marker = ">"
		}
		line := fmt.Sprintf("%s %s %s %s %s %4d %s",
			marker, padRight(action, 5), padRight(kind, 7), padRight(target, 22),
			padRight(r.PortsString(), 14), flows, state)
		if strings.TrimSpace(errText) != "" {
			line += " ! " + sanitize(errText)
		}
		line = truncateLine(line, width)
		if i == m.netSel {
			line = highlightRow(line, width)
		}
		lines = append(lines, line)
	}
	return lines
}

func usbFlags(row usbRow) string {
	var flags []string
	if row.hid {
		flags = append(flags, "HID/input")
	}
	if row.storage {
		if row.mounted {
			flags = append(flags, "storage(mounted)")
		} else {
			flags = append(flags, "storage")
		}
	} else if row.mounted {
		flags = append(flags, "mounted")
	}
	if len(flags) == 0 {
		return "-"
	}
	return strings.Join(flags, "+")
}

func (m *policyModel) usbBody(width, capacity int) []string {
	if !m.hasSnapshot {
		return []string{styleInfo.Render("Waiting for policy snapshot ...")}
	}
	rows := usbRowsFromSnapshot(&m.snapshot)
	if len(rows) == 0 {
		return []string{
			styleHint.Render("No USB devices discovered and no authorized rules."),
			styleHint.Render("Press r to rescan."),
		}
	}
	m.usbSel = clampIndex(m.usbSel, len(rows))
	header := "  " + padRight("PORT", 7) + " " + padRight("ID", 9) + " " +
		padRight("SERIAL", 14) + " " + padRight("FLAGS", 14) + " " +
		padRight("AUTH", 4) + " STATE"
	rowsCap := (capacity - 1) / 2
	if rowsCap < 1 {
		rowsCap = 1
	}
	start, end := window(len(rows), m.usbSel, rowsCap)
	header += fmt.Sprintf("  [%d-%d of %d]", start+1, end, len(rows))
	lines := []string{styleColumnHeader.Render(padANSI(truncateLine(header, width), width))}
	for i := start; i < end; i++ {
		row := rows[i]
		marker := " "
		if i == m.usbSel {
			marker = ">"
		}
		auth := "no"
		if row.authorized {
			auth = "yes"
		}
		state := row.state
		if strings.TrimSpace(state) == "" {
			state = "not allowed"
		}
		line1 := fmt.Sprintf("%s %s %s %s %s %s %s",
			marker,
			padRight(dash(row.port), 7),
			padRight(dash(row.vendor)+":"+dash(row.product), 9),
			padRight(dash(row.serial), 14),
			padRight(usbFlags(row), 14),
			padRight(auth, 4),
			state,
		)
		extra := fmt.Sprintf("    product=%s  manufacturer=%s", dash(row.productName), dash(row.manufacturer))
		if row.ruleID != "" {
			extra += "  rule=" + row.ruleID
		}
		if strings.TrimSpace(row.errText) != "" {
			extra += "  error=" + sanitize(row.errText)
		}
		line1 = truncateLine(line1, width)
		if i == m.usbSel {
			line1 = highlightRow(line1, width)
		}
		lines = append(lines, line1, styleHint.Render(truncateLine(extra, width)))
	}
	return lines
}

func (m *policyModel) statusLines(width int) []string {
	if !m.hasSnapshot {
		return []string{"Waiting for policy supervisor snapshot ..."}
	}
	snap := &m.snapshot
	lines := []string{
		styleSection.Render("Status summary (d toggles details)"),
		fmt.Sprintf("Instance: %s  VM: %s  uptime: %s", snap.Instance.Name, snap.VMState, formatUptime(snap.UptimeSeconds)),
		fmt.Sprintf("Resources: %d MiB  %d vCPU  %d GiB disk", snap.Instance.MemoryMiB, snap.Instance.VCPUs, snap.Instance.DiskGiB),
		fmt.Sprintf("Policy generation: %d  active flows: %d  errors: %d", snap.Generation, snap.ActiveFlows, snapshotErrorCount(*snap)),
		fmt.Sprintf("Reconciled: %v  supervisor PID: %d  QEMU PID: %d", snap.Reconciled, snap.SupervisorPID, snap.QemuPID),
	}
	if snap.LastMutationAt != nil {
		lines = append(lines, "Last mutation: "+snap.LastMutationAt.Format(time.RFC3339))
	}
	if strings.TrimSpace(snap.Error) != "" {
		lines = append(lines, styleError.Render("Supervisor error: "+snap.Error))
	}
	if !m.statusDetails {
		lines = append(lines, "", styleHint.Render("Press d for paths, item status, and supervisor events."))
		return lines
	}
	lines = append(lines,
		"", styleSection.Render("Paths and sockets:"),
		"Instance dir: "+snap.InstanceDir,
		"Runtime dir: "+snap.RuntimeDir,
		"QMP socket: "+snap.QMPPath,
		"Control socket: "+snap.ControlPath,
		"", styleSection.Render("Item status:"),
	)
	if len(snap.Items) == 0 {
		lines = append(lines, "  (none)")
	}
	for _, it := range snap.Items {
		label := it.Name
		if label == "" {
			label = it.ID
		}
		lines = append(lines, fmt.Sprintf("  [%s] %s desired=%q actual=%q state=%s flows=%d",
			it.Kind, label, it.Desired, it.Actual, it.State, it.Flows))
		if strings.TrimSpace(it.Error) != "" {
			lines = append(lines, styleError.Render("      error: "+it.Error))
		}
	}
	lines = append(lines, "", styleSection.Render("Supervisor events (last 100):"))
	events := snap.Events
	if len(events) > 100 {
		events = events[len(events)-100:]
	}
	if len(events) == 0 {
		lines = append(lines, "  (none)")
	}
	for _, ev := range events {
		level := ev.Level
		if level == "" {
			level = "info"
		}
		lines = append(lines, fmt.Sprintf("  %s [%s] %s", shortTime(ev.Time), level, ev.Message))
	}
	var wrapped []string
	for _, line := range lines {
		if strings.ContainsRune(line, '\x1b') {
			wrapped = append(wrapped, line)
			continue
		}
		wrapped = append(wrapped, wrapText(line, width)...)
	}
	return wrapped
}

func (m *policyModel) statusBody(width, capacity int) []string {
	lines := m.statusLines(width)
	if capacity <= 0 || len(lines) <= capacity {
		return lines
	}
	maxScroll := len(lines) - capacity
	if m.statusScroll > maxScroll {
		m.statusScroll = maxScroll
	}
	if m.statusScroll < 0 {
		m.statusScroll = 0
	}
	start := m.statusScroll
	end := start + capacity
	if end > len(lines) {
		end = len(lines)
	}
	return lines[start:end]
}

func policyHelpLines() []string {
	return []string{
		styleTitle.Render("Keyboard help - policy screen"),
		"",
		"1-5 / Tab / Shift+Tab  switch tabs",
		"Up/Down or j/k         select a row (Status tab: scroll)",
		"Filesystem: a add, m ro/rw (confirm), d remove (confirm)",
		"  Add share: Up/Down browse, Enter open dir, Backspace parent, . hidden, c cwd special, Tab use/next",
		"  Add browser starts in CWD, or in the last added share directory; cwd resolves at supervisor start.",
		"Network:    Left/Right switch Firewall and Local port forwards",
		"  Firewall:   a add, Enter edit selected (Ctrl+A action, Ctrl+T kind)",
		"  Forwards:   a add, Enter edit, d remove; host 127.0.0.1 -> guest TCP",
		"  Ports blank = 0-65535; single ports and ranges (e.g. 80,443,8000-9000) are valid.",
		"  Precedence: host rules override network rules; deny beats allow within each layer.",
		"  Unmatched destinations are denied. d removes (confirm; closes affected flows).",
		"USB:        Space authorize/revoke, r rescan; table refreshes each second",
		"  HID/input and mounted-storage authorization always asks confirmation",
		"Status:     s start/stop (stop confirms), o attach, d toggle details, PgUp/PgDn scroll",
		"            Ctrl-D during attach returns to TUI; running omp stays alive",
		"Presets:    Up/Down select, Enter apply (confirm), s save current policy, d delete custom",
		"            Built-in presets are compiled in; custom presets live in presets.json.",
		"General:    r refresh, ? help, q quit TUI (VM keeps running), Ctrl+C quit",
		"Esc:        close help/form/confirm; back to manager if opened from it",
		"Confirmations start at No and are never preselected.",
		"Only conflicting resource controls are disabled while a request is pending;",
		"other tabs remain navigable and the TUI stays responsive.",
		"Forms validate locally and reject invalid/duplicate entries before sending.",
		"Errors stay visible in the status/error lines rather than disappearing.",
		"The bottom action bar always lists context commands; (key label) means unavailable.",
		"At narrow sizes, secondary commands remain available through their keys and Help.",
		"Set OMPBOX_TUI_ASCII=1 for ASCII icon fallbacks.",
	}
}
