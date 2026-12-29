package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/control"
	"ompbox/internal/paths"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
	"ompbox/internal/store"
)

const (
	snapshotRequestTimeout = 3 * time.Second
	startRequestTimeout    = 330 * time.Second
	stopRequestTimeout     = 120 * time.Second
	mutationTimeout        = 150 * time.Second
	usbScanTimeout         = 20 * time.Second
	pollInterval           = 800 * time.Millisecond
	usbPollInterval        = time.Second
)

// Run opens the keyboard-driven instance manager.
func Run(dataRoot, runtimeRoot string) error {
	configureTerminalColors()
	m := newManagerModel(dataRoot, runtimeRoot)
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

type managerRow struct {
	spec        protocol.InstanceSpec
	policy      policy.Policy
	snap        *protocol.Snapshot
	state       string
	errorCount  int
	unreachable bool
	rowErr      string
}

type managerLoadMsg struct {
	seq  int
	rows []managerRow
	err  error
}

type managerResultMsg struct {
	name       string
	tag        string
	label      string
	resp       protocol.Response
	err        error
	thenAttach bool
}

type createResultMsg struct {
	spec protocol.InstanceSpec
	err  error
}

type managerModel struct {
	dataRoot    string
	runtimeRoot string
	width       int
	height      int

	rows        []managerRow
	selected    int
	loadSeq     int
	appliedSeq  int
	loading     bool
	loadErr     string
	actionErr   string
	statusMsg   string
	busy        map[string]bool
	form        *newInstanceForm
	profileForm *ompProfileForm
	confirm     *confirmState
	help        bool
	policy      *policyModel
	profiles    *ompProfilesModel
	manifests   *manifestExportModel
}

func newManagerModel(dataRoot, runtimeRoot string) *managerModel {
	return &managerModel{
		dataRoot:    dataRoot,
		runtimeRoot: runtimeRoot,
		width:       80,
		height:      24,
		busy:        make(map[string]bool),
	}
}

func (m *managerModel) Init() tea.Cmd {
	m.loadSeq++
	m.loading = true
	return loadManagerRowsCmd(m.dataRoot, m.runtimeRoot, m.loadSeq)
}

func (m *managerModel) startRefresh() tea.Cmd {
	m.loadSeq++
	m.loading = true
	return loadManagerRowsCmd(m.dataRoot, m.runtimeRoot, m.loadSeq)
}

func loadManagerRowsCmd(dataRoot, runtimeRoot string, seq int) tea.Cmd {
	return func() tea.Msg {
		specs, err := store.ListInstances(dataRoot)
		if err != nil {
			return managerLoadMsg{seq: seq, err: err}
		}
		rows := make([]managerRow, len(specs))
		for i, spec := range specs {
			row := managerRow{spec: spec, state: protocol.StateStopped, policy: policy.Empty()}
			if p, err := store.LoadPolicy(dataRoot, spec.Name); err != nil {
				row.rowErr = "load policy: " + err.Error()
			} else {
				row.policy = p
			}
			rows[i] = row
		}
		type snapResult struct {
			idx  int
			snap *protocol.Snapshot
			err  error
		}
		ch := make(chan snapResult, len(specs))
		for i := range specs {
			go func(idx int, name string) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				resp, err := control.RequestOnce(ctx, dataRoot, runtimeRoot, name, protocol.MethodSnapshot, nil, snapshotRequestTimeout)
				if err != nil {
					ch <- snapResult{idx: idx, err: err}
					return
				}
				if errText := responseError(resp, nil); errText != "" {
					ch <- snapResult{idx: idx, err: errors.New(errText)}
					return
				}
				if resp.Snapshot == nil {
					ch <- snapResult{idx: idx, err: errors.New("empty snapshot")}
					return
				}
				ch <- snapResult{idx: idx, snap: resp.Snapshot}
			}(i, specs[i].Name)
		}
		for range specs {
			res := <-ch
			row := &rows[res.idx]
			if res.err != nil {
				row.unreachable = true
				row.state = "unreachable"
				if row.rowErr == "" {
					row.rowErr = res.err.Error()
				} else {
					row.rowErr += "; " + res.err.Error()
				}
				continue
			}
			applySnapshotToRow(row, res.snap)
			row.rowErr = ""
		}
		return managerLoadMsg{seq: seq, rows: rows}
	}
}

func applySnapshotToRow(row *managerRow, snap *protocol.Snapshot) {
	if snap == nil {
		return
	}
	row.snap = snap
	row.state = snap.VMState
	if row.state == "" {
		row.state = protocol.StateStopped
	}
	row.policy = snap.Policy
	row.errorCount = snapshotErrorCount(*snap)
	row.unreachable = false
	if snap.Instance.Name != "" {
		row.spec = snap.Instance
	}
}

func (m *managerModel) applyRowSnapshot(name string, snap *protocol.Snapshot) {
	if snap == nil {
		return
	}
	for i := range m.rows {
		if m.rows[i].spec.Name == name {
			applySnapshotToRow(&m.rows[i], snap)
			m.rows[i].rowErr = ""
			return
		}
	}
}

func (m *managerModel) clampSelection() {
	m.selected = clampIndex(m.selected, len(m.rows))
}

func (m *managerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	// Manager-level asynchronous results must still be consumed while the
	// nested policy screen is open.
	switch msg := msg.(type) {
	case managerLoadMsg:
		m.handleManagerLoad(msg)
		return m, nil
	case managerResultMsg:
		return m, m.handleManagerResult(msg)
	case createResultMsg:
		return m, m.handleCreateResult(msg)
	}

	if m.policy != nil {
		if ws, ok := msg.(tea.WindowSizeMsg); ok {
			m.width = ws.Width
			m.height = ws.Height
			if m.form != nil {
				m.form.setWidth(m.width)
			}
		}
		cmd := m.policy.update(msg)
		if m.policy != nil && m.policy.exitToManager {
			m.policy.close()
			m.policy = nil
			refresh := m.startRefresh()
			if cmd == nil {
				return m, refresh
			}
			return m, tea.Batch(cmd, refresh)
		}
		return m, cmd
	}
	if m.profiles != nil {
		if ws, ok := msg.(tea.WindowSizeMsg); ok {
			m.width = ws.Width
			m.height = ws.Height
			m.profiles.setSize(m.width, m.height)
		}
		cmd := m.profiles.update(msg)
		if m.profiles != nil && m.profiles.exitToManager {
			m.profiles = nil
			return m, m.startRefresh()
		}
		return m, cmd
	}
	if m.manifests != nil {
		if ws, ok := msg.(tea.WindowSizeMsg); ok {
			m.width = ws.Width
			m.height = ws.Height
			m.manifests.setSize(m.width, m.height)
		}
		cmd := m.manifests.update(msg)
		if m.manifests != nil && m.manifests.exitToManager {
			m.manifests = nil
			return m, m.startRefresh()
		}
		return m, cmd
	}

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		if m.form != nil {
			m.form.setWidth(m.width)
		}
		return m, nil
	case attachDoneMsg:
		return m, m.handleAttachDone(msg)
	case tea.KeyMsg:
		return m, m.handleKey(msg)
	}
	return m, nil
}

func (m *managerModel) handleManagerLoad(msg managerLoadMsg) {
	if msg.seq < m.appliedSeq {
		return
	}
	m.appliedSeq = msg.seq
	if msg.seq == m.loadSeq {
		m.loading = false
	}
	if msg.err != nil {
		m.loadErr = "list instances: " + msg.err.Error()
		return
	}
	m.loadErr = ""
	m.rows = msg.rows
	m.clampSelection()
}

func (m *managerModel) handleManagerResult(msg managerResultMsg) tea.Cmd {
	delete(m.busy, msg.name)
	if msg.resp.Snapshot != nil {
		m.applyRowSnapshot(msg.name, msg.resp.Snapshot)
	}
	if errText := responseError(msg.resp, msg.err); errText != "" {
		m.actionErr = msg.label + ": " + errText
		m.statusMsg = msg.label + " failed"
		return nil
	}
	m.actionErr = ""
	if msg.tag == "readOMPConfig" {
		profiles, _ := store.LoadOMPProfiles(m.dataRoot)
		suggested := suggestedOMPProfileName(msg.name, profiles)
		form, cmd := newOMPProfileForm(m.width, suggested, msg.name, msg.resp.OMPConfig, msg.resp.OMPModels)
		m.profileForm = form
		m.statusMsg = "save sandbox OMP config as profile"
		return cmd
	}
	switch msg.tag {
	case "start":
		m.statusMsg = "started " + msg.name
		if msg.thenAttach {
			if msg.resp.Snapshot != nil && msg.resp.Snapshot.VMState != "" && msg.resp.Snapshot.VMState != protocol.StateRunning {
				m.actionErr = "cannot attach: VM is " + msg.resp.Snapshot.VMState
				m.statusMsg = "attach blocked"
				return nil
			}
			if m.policy != nil {
				m.statusMsg = "started " + msg.name + "; attach skipped while policy screen is open"
				return m.startRefresh()
			}
			m.statusMsg = "started " + msg.name + "; attaching ..."
			return attachExecCmd(msg.name)
		}
	case "stop":
		m.statusMsg = "stopped " + msg.name
	case "destroy":
		m.statusMsg = "destroyed " + msg.name
		m.selected = clampIndex(m.selected, len(m.rows))
	default:
		m.statusMsg = msg.label + " ok"
	}
	return m.startRefresh()
}

func (m *managerModel) handleAttachDone(msg attachDoneMsg) tea.Cmd {
	if msg.err != nil {
		m.actionErr = "attach: " + msg.err.Error()
		m.statusMsg = "attach exited with error"
	} else {
		m.statusMsg = "attach exited"
	}
	return m.startRefresh()
}

func (m *managerModel) handleCreateResult(msg createResultMsg) tea.Cmd {
	if msg.err != nil {
		if m.form != nil {
			m.form.submitting = false
			m.form.err = msg.err.Error()
		}
		m.actionErr = "create instance: " + msg.err.Error()
		m.statusMsg = "create failed"
		return nil
	}
	m.actionErr = ""
	m.form = nil
	m.statusMsg = "created instance " + msg.spec.Name
	return m.openPolicy(msg.spec.Name)
}

func (m *managerModel) openPolicy(name string) tea.Cmd {
	p := newPolicyModel(m.dataRoot, m.runtimeRoot, name, true)
	p.width = m.width
	p.height = m.height
	m.policy = p
	return p.Init()
}

func (m *managerModel) handleKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	if key == "ctrl+c" {
		return tea.Quit
	}
	if m.form != nil {
		return m.handleNewFormKey(msg)
	}
	if m.profileForm != nil {
		return m.handleOMPProfileFormKey(msg)
	}
	if m.confirm != nil {
		return m.handleConfirmKey(msg)
	}
	if m.help {
		switch key {
		case "?", "esc", "enter":
			m.help = false
		case "q":
			return tea.Quit
		}
		return nil
	}
	switch key {
	case "q":
		return tea.Quit
	case "?":
		m.help = true
		return nil
	case "up", "k":
		m.selected = clampIndex(m.selected-1, len(m.rows))
		return nil
	case "down", "j":
		m.selected = clampIndex(m.selected+1, len(m.rows))
		return nil
	case "r":
		if m.loading {
			m.statusMsg = "refresh already in progress"
			return nil
		}
		m.statusMsg = "refreshing instance list ..."
		return m.startRefresh()
	case "n":
		form, cmd := newNewInstanceForm(m.width)
		presets, err := store.ListPresets(m.dataRoot)
		if err != nil {
			form.presetsErr = err.Error()
		}
		form.setPresets(presets)
		ompProfiles, ompErr := store.LoadOMPProfiles(m.dataRoot)
		ompErrText := ""
		if ompErr != nil {
			ompErrText = ompErr.Error()
		}
		form.setOMPProfiles(ompProfiles, ompErrText)
		form.name.SetValue(m.suggestedInstanceName())
		m.form = form
		m.statusMsg = "creating a new instance"
		return cmd
	case "enter":
		return m.startAttach()
	case "e":
		row, ok := m.selectedRow()
		if !ok {
			return nil
		}
		name := row.spec.Name
		if m.busy[name] {
			m.statusMsg = "action in progress for " + name + "; wait for it to finish"
			return nil
		}
		return m.openPolicy(name)
	case "s":
		return m.startOrStopVM()
	case "d":
		return m.confirmDestroy()
	case "c":
		return m.readSelectedOMPConfig()
	case "p":
		m.profiles = newOMPProfilesModel(m.dataRoot)
		m.profiles.setSize(m.width, m.height)
		m.actionErr = ""
		m.statusMsg = "OMP profiles"
		return nil
	case "x":
		m.manifests = newManifestExportModel(m.dataRoot)
		m.manifests.setSize(m.width, m.height)
		m.actionErr = ""
		m.statusMsg = "export sandbox manifest"
		return nil
	}
	return nil
}

func (m *managerModel) readSelectedOMPConfig() tea.Cmd {
	row, ok := m.selectedRow()
	if !ok {
		return nil
	}
	name := row.spec.Name
	if m.busy[name] {
		m.statusMsg = "action in progress for " + name + "; wait for it to finish"
		return nil
	}
	if row.state != protocol.StateRunning {
		m.actionErr = fmt.Sprintf("cannot save OMP config from %q: VM must be running (state: %s)", name, row.state)
		m.statusMsg = "save OMP config blocked"
		return nil
	}
	return m.beginManagerAction(name, "readOMPConfig", "read OMP config "+name,
		protocol.MethodReadOMPConfig, nil, mutationTimeout, false)
}

func (m *managerModel) handleOMPProfileFormKey(msg tea.KeyMsg) tea.Cmd {
	f := m.profileForm
	if f == nil {
		return nil
	}
	switch msg.String() {
	case "esc":
		m.profileForm = nil
		m.statusMsg = "save OMP profile cancelled"
		return nil
	case "tab":
		return f.moveFocus(1)
	case "shift+tab":
		return f.moveFocus(-1)
	case "enter":
		return m.submitOMPProfileForm()
	default:
		return f.updateFocused(msg)
	}
}

func (m *managerModel) submitOMPProfileForm() tea.Cmd {
	f := m.profileForm
	if f == nil {
		return nil
	}
	f.err = ""
	profile, err := store.NormalizeOMPProfile(store.OMPProfile{
		Name:           f.name.Value(),
		Description:    f.description.Value(),
		Config:         f.config,
		ModelsConfig:   f.models,
		SourceInstance: f.sourceInstance,
	})
	if err != nil {
		f.err = err.Error()
		m.actionErr = "save OMP profile: " + err.Error()
		m.statusMsg = "OMP profile validation failed"
		return nil
	}
	if _, err := store.SaveOMPProfile(m.dataRoot, profile); err != nil {
		f.err = err.Error()
		m.actionErr = "save OMP profile: " + err.Error()
		m.statusMsg = "OMP profile save failed"
		return nil
	}
	m.profileForm = nil
	m.actionErr = ""
	m.statusMsg = "OMP profile saved: " + profile.Name
	return nil
}

func (m *managerModel) handleConfirmKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	c := m.confirm
	switch key {
	case "q":
		return tea.Quit
	case "esc", "n", "N":
		m.confirm = nil
		m.statusMsg = "cancelled"
		return nil
	case "y", "Y":
		c.yes = true
		return m.applyConfirm()
	case "enter":
		if !c.yes {
			m.confirm = nil
			m.statusMsg = "cancelled (No selected)"
			return nil
		}
		return m.applyConfirm()
	case "left", "right", "tab", "shift+tab":
		c.yes = !c.yes
		return nil
	default:
		if isSpaceKey(key) {
			c.yes = !c.yes
		}
		return nil
	}
}

func (m *managerModel) applyConfirm() tea.Cmd {
	c := m.confirm
	if c == nil {
		return nil
	}
	m.confirm = nil
	name := c.name
	if m.busy[name] {
		m.statusMsg = "action already in progress for " + name
		return nil
	}
	switch c.kind {
	case confirmVMStop:
		return m.beginManagerAction(name, "stop", "stop VM "+name, protocol.MethodStop, nil, stopRequestTimeout, false)
	case confirmDestroy:
		return m.beginManagerAction(name, "destroy", "destroy "+name, protocol.MethodDestroy, nil, mutationTimeout, false)
	}
	return nil
}

func (m *managerModel) beginManagerAction(name, tag, label string, method protocol.Method, params any, timeout time.Duration, thenAttach bool) tea.Cmd {
	m.busy[name] = true
	m.actionErr = ""
	m.statusMsg = label + " ..."
	return managerRequestCmd(m.dataRoot, m.runtimeRoot, name, method, params, timeout, tag, label, thenAttach)
}

func managerRequestCmd(dataRoot, runtimeRoot, name string, method protocol.Method, params any, timeout time.Duration, tag, label string, thenAttach bool) tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()
		if timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout+5*time.Second)
			defer cancel()
		}
		resp, err := control.RequestOnce(ctx, dataRoot, runtimeRoot, name, method, params, timeout)
		return managerResultMsg{
			name: name, tag: tag, label: label, resp: resp, err: err, thenAttach: thenAttach,
		}
	}
}

func (m *managerModel) selectedRow() (*managerRow, bool) {
	if m.selected < 0 || m.selected >= len(m.rows) {
		return nil, false
	}
	return &m.rows[m.selected], true
}

func (m *managerModel) startAttach() tea.Cmd {
	row, ok := m.selectedRow()
	if !ok {
		return nil
	}
	name := row.spec.Name
	if m.busy[name] {
		m.statusMsg = "action in progress for " + name + "; wait for it to finish"
		return nil
	}
	switch row.state {
	case protocol.StateRunning:
		if row.snap != nil && !row.snap.Reconciled {
			m.actionErr = "cannot attach: VM is not reconciled yet"
			m.statusMsg = "attach blocked"
			return nil
		}
		return attachExecCmd(name)
	case protocol.StateStarting, protocol.StateStopping:
		m.actionErr = "cannot attach while VM is " + row.state
		m.statusMsg = "attach blocked"
		return nil
	}
	m.statusMsg = "ensuring VM is started before attach ..."
	return m.beginManagerAction(name, "start", "start VM "+name, protocol.MethodStart, nil, startRequestTimeout, true)
}

func (m *managerModel) startOrStopVM() tea.Cmd {
	row, ok := m.selectedRow()
	if !ok {
		return nil
	}
	name := row.spec.Name
	if m.busy[name] {
		m.statusMsg = "action in progress for " + name + "; wait for it to finish"
		return nil
	}
	state := row.state
	if state == "" {
		state = protocol.StateStopped
	}
	switch state {
	case protocol.StateRunning:
		c := newConfirm(confirmVMStop, "Stop VM",
			fmt.Sprintf("Stop the VM for instance %q?", name),
			"Running guest processes and mounts will be shut down.")
		c.name = name
		m.confirm = c
		return nil
	case protocol.StateStarting, protocol.StateStopping:
		m.statusMsg = "VM is " + state + "; wait for it to finish"
		return nil
	default:
		return m.beginManagerAction(name, "start", "start VM "+name, protocol.MethodStart, nil, startRequestTimeout, false)
	}
}

func (m *managerModel) confirmDestroy() tea.Cmd {
	row, ok := m.selectedRow()
	if !ok {
		return nil
	}
	name := row.spec.Name
	if m.busy[name] {
		m.statusMsg = "action in progress for " + name + "; wait for it to finish"
		return nil
	}
	if row.state != protocol.StateStopped {
		m.actionErr = fmt.Sprintf("cannot destroy %q: VM must be stopped (state: %s)", name, row.state)
		m.statusMsg = "destroy refused"
		return nil
	}
	c := newConfirm(confirmDestroy, "Destroy instance",
		fmt.Sprintf("Destroy instance %q?", name),
		"This deletes the instance disk, policy, and metadata.",
		"Host share directories are never deleted.")
	c.name = name
	m.confirm = c
	return nil
}

func (m *managerModel) handleNewFormKey(msg tea.KeyMsg) tea.Cmd {
	f := m.form
	if f.submitting {
		return nil
	}
	switch msg.String() {
	case "esc":
		m.form = nil
		m.statusMsg = "new instance cancelled"
		return nil
	case "tab", "down":
		return f.moveFocus(1)
	case "shift+tab", "up":
		return f.moveFocus(-1)
	case "left":
		if f.focus == 4 {
			f.cyclePreset(-1)
			return nil
		}
		if f.focus == 5 {
			f.cycleOMPProfile(-1)
			return nil
		}
		return f.updateFocused(msg)
	case "right":
		if f.focus == 4 {
			f.cyclePreset(1)
			return nil
		}
		if f.focus == 5 {
			f.cycleOMPProfile(1)
			return nil
		}
		return f.updateFocused(msg)
	case "enter":
		return m.submitNewForm()
	default:
		return f.updateFocused(msg)
	}
}

func (m *managerModel) suggestedInstanceName() string {
	for i := 0; i < 10000; i++ {
		name := "sandbox"
		if i > 0 {
			name = fmt.Sprintf("sandbox-%d", i+1)
		}
		if store.InstanceExists(m.dataRoot, name) {
			continue
		}
		exists := false
		for _, row := range m.rows {
			if row.spec.Name == name {
				exists = true
				break
			}
		}
		if !exists {
			return name
		}
	}
	return "sandbox-new"
}

func (m *managerModel) submitNewForm() tea.Cmd {
	f := m.form
	if f == nil || f.submitting {
		return nil
	}
	f.err = ""
	name := strings.TrimSpace(f.name.Value())
	if err := store.ValidateInstanceName(name); err != nil {
		f.err = err.Error()
		m.actionErr = "new instance: " + err.Error()
		m.statusMsg = "validation failed"
		return nil
	}
	mem, vcpus, disk, err := parseNewInstanceValues(f)
	if err != nil {
		f.err = err.Error()
		m.actionErr = "new instance: " + err.Error()
		m.statusMsg = "validation failed"
		return nil
	}
	spec := protocol.InstanceSpec{Name: name, MemoryMiB: mem, VCPUs: vcpus, DiskGiB: disk}
	if err := store.ValidateSpec(spec); err != nil {
		f.err = err.Error()
		m.actionErr = "new instance: " + err.Error()
		m.statusMsg = "validation failed"
		return nil
	}
	image := paths.GuestImage(m.dataRoot)
	if fi, err := os.Stat(image); err != nil {
		f.err = fmt.Sprintf("guest image %s: %v (run scripts/build-image.sh)", image, err)
		m.actionErr = "new instance: " + f.err
		m.statusMsg = "validation failed"
		return nil
	} else if !fi.Mode().IsRegular() {
		f.err = fmt.Sprintf("guest image is not a regular file: %s", image)
		m.actionErr = "new instance: " + f.err
		m.statusMsg = "validation failed"
		return nil
	}
	if store.InstanceExists(m.dataRoot, name) {
		f.err = fmt.Sprintf("instance %q already exists", name)
		m.actionErr = "new instance: " + f.err
		m.statusMsg = "validation failed"
		return nil
	}
	initialPolicy := policy.Empty()
	if preset, ok := f.selectedPreset(); ok {
		initialPolicy = preset.Policy.Clone()
	}
	f.submitting = true
	f.err = ""
	m.actionErr = ""
	m.statusMsg = "creating instance " + name + " ..."
	ompProfile := ""
	if profile, ok := f.selectedOMPProfile(); ok {
		ompProfile = profile.Name
	}
	params := store.CreateParams{
		Name:             name,
		MemoryMiB:        mem,
		VCPUs:            vcpus,
		DiskGiB:          disk,
		BaseImage:        image,
		OMPConfigProfile: ompProfile,
		Policy:           initialPolicy,
	}
	dataRoot := m.dataRoot
	return func() tea.Msg {
		spec, err := store.CreateInstance(dataRoot, params)
		return createResultMsg{spec: spec, err: err}
	}
}

func (m *managerModel) View() string {
	return m.view()
}

func (m *managerModel) view() string {
	if m.policy != nil {
		return m.policy.view()
	}
	if m.profiles != nil {
		return m.profiles.view()
	}
	if m.manifests != nil {
		return m.manifests.view()
	}
	width, height := defaultSize(m.width, m.height)
	innerWidth := frameInnerWidth(width)
	listMode := false
	status := m.managerStatusLines(innerWidth, listMode)
	actions := m.managerActionButtons()
	capacity := menuBodyRows(width, height, nil, status, actions)

	var body []string
	switch {
	case m.help:
		body = wrapPlainLines(managerHelpLines(), innerWidth)
	case m.confirm != nil:
		body = m.confirm.render(innerWidth)
	case m.form != nil:
		m.form.setWidth(innerWidth)
		body = m.form.render(innerWidth, capacity, m.dataRoot)
	case m.profileForm != nil:
		m.profileForm.setWidth(innerWidth)
		body = m.profileForm.render(innerWidth, capacity)
	default:
		listMode = true
	}

	if listMode {
		body = m.managerListBody(innerWidth, capacity)
	}
	title := styleIconNeon.Render(iconMonitor) + " " +
		styleBrand.Render("OMP//SANDBOX") +
		styleTitleSep.Render(" › ") +
		styleTitleBar.Render("Instance manager")
	return composeFramedMenu(width, height, title, nil, body, status, actions)
}

func (m *managerModel) managerStatusLines(width int, includeSelected bool) []string {
	var lines []string
	for name, active := range m.busy {
		if active {
			lines = append(lines, wrapStyled("request in progress: "+name, width, styleStatus)...)
		}
	}
	if includeSelected {
		if row, ok := m.selectedRow(); ok {
			spec := row.spec
			ompConfig := spec.OMPConfigProfile
			if ompConfig == "" {
				ompConfig = "image-default"
			}
			lines = append(lines, wrapStyled(fmt.Sprintf("> selected %s: %d MiB, %d vCPU, %d GiB, image=%s, omp-config=%s",
				spec.Name, spec.MemoryMiB, spec.VCPUs, spec.DiskGiB, spec.BaseImage, ompConfig), width, styleInfo)...)
			if row.rowErr != "" {
				lines = append(lines, wrapStyled("✖ "+row.rowErr, width, styleError)...)
			}
			if row.snap != nil && strings.TrimSpace(row.snap.Error) != "" {
				lines = append(lines, wrapStyled("✖ supervisor: "+row.snap.Error, width, styleError)...)
			}
		}
	}
	if m.statusMsg != "" {
		lines = append(lines, wrapStyled("● status: "+m.statusMsg, width, styleStatus)...)
	}
	if m.loadErr != "" {
		lines = append(lines, wrapStyled("✖ list error: "+m.loadErr, width, styleError)...)
	}
	if m.actionErr != "" {
		lines = append(lines, wrapStyled("✖ ERROR: "+m.actionErr, width, styleError)...)
	}
	return lines
}

func (m *managerModel) managerActionButtons() []actionButton {
	if m.help {
		return helpActionButtons()
	}
	if m.confirm != nil {
		return confirmActionButtons()
	}
	if m.form != nil {
		cycleLabel := "Preset"
		cycleEnabled := m.form.focus == 4 && len(m.form.presets) > 1
		if m.form.focus == 5 {
			cycleLabel = "Profile"
			cycleEnabled = len(m.form.ompProfiles)+1 > 1
		}
		return []actionButton{
			{Key: "Tab/Shift+Tab", Label: "Field", Enabled: true},
			{Key: "Left/Right", Label: cycleLabel, Enabled: cycleEnabled},
			{Key: "Enter", Label: "Create", Enabled: true},
			{Key: "Esc", Label: "Cancel", Enabled: true},
			{Key: "Ctrl+C", Label: "Quit", Enabled: true},
		}
	}
	if m.profileForm != nil {
		return []actionButton{
			{Key: "Tab", Label: "Next", Enabled: true},
			{Key: "Shift+Tab", Label: "Prev", Enabled: true},
			{Key: "Enter", Label: "Save Profile", Enabled: true},
			{Key: "Esc", Label: "Cancel", Enabled: true},
			{Key: "Ctrl+C", Label: "Quit", Enabled: true},
		}
	}
	row, hasRow := m.selectedRow()
	state := ""
	busy := false
	if hasRow {
		state = row.state
		if state == "" {
			state = protocol.StateStopped
		}
		busy = m.busy[row.spec.Name]
	}
	canAct := hasRow && !busy
	canTransition := canAct && state != protocol.StateStarting && state != protocol.StateStopping
	startStopLabel := "Start/Stop"
	switch state {
	case protocol.StateRunning:
		startStopLabel = "Stop VM"
	case protocol.StateStopped, "":
		startStopLabel = "Start VM"
	}
	return []actionButton{
		{Key: "Up/Down", Label: "Select", Enabled: len(m.rows) > 0},
		{Key: "Enter", Label: "Enter VM", Enabled: canTransition},
		{Key: "e", Label: "Policy", Enabled: canAct},
		{Key: "n", Label: "New", Enabled: true},
		{Key: "s", Label: startStopLabel, Enabled: canTransition},
		{Key: "d", Label: "Destroy", Enabled: canAct && state == protocol.StateStopped},
		{Key: "c", Label: "Save OMP", Enabled: canAct && state == protocol.StateRunning},
		{Key: "p", Label: "Profiles", Enabled: true},
		{Key: "x", Label: "Manifest", Enabled: true},
		{Key: "r", Label: "Refresh", Enabled: !m.loading},
		{Key: "?", Label: "Help", Enabled: true},
		{Key: "q", Label: "Quit", Enabled: true},
	}
}

func (m *managerModel) managerListBody(width, capacity int) []string {
	if len(m.rows) == 0 {
		if m.loading {
			return []string{styleInfo.Render("Loading instances ...")}
		}
		return []string{styleHint.Render("No instances. Press n to create one.")}
	}
	header := "  " + padRight("NAME", 32) + " " + padRight("STATE", 12) + " " +
		padRight("GEN", 4) + " " + padRight("FS", 3) + " " + padRight("NET", 3) + " " +
		padRight("FWD", 3) + " " + padRight("USB", 3) + " " + "ERR"
	rowsCap := capacity - 1
	if rowsCap < 1 {
		rowsCap = 1
	}
	start, end := window(len(m.rows), m.selected, rowsCap)
	lines := []string{styleColumnHeader.Render(padANSI(truncateLine(header, width), width))}
	for i := start; i < end; i++ {
		row := m.rows[i]
		marker := " "
		if i == m.selected {
			marker = ">"
		}
		state := row.state
		if state == "" {
			state = protocol.StateStopped
		}
		gen := row.policy.Generation
		line := fmt.Sprintf("%s %s %s %4d %3d %3d %3d %3d %3d",
			marker,
			padRight(row.spec.Name, 32),
			padRight(state, 12),
			gen,
			len(row.policy.Shares),
			len(row.policy.Network),
			len(row.policy.PortForwards),
			len(row.policy.USB),
			row.errorCount,
		)
		line = truncateLine(line, width)
		if i == m.selected {
			line = highlightRow(line, width)
		}
		lines = append(lines, line)
	}
	return lines
}

func managerHelpLines() []string {
	return []string{
		styleTitle.Render("Keyboard help - instance manager"),
		"",
		"Enter                    enter selected VM (starts it if needed; Ctrl-D detaches while omp keeps running)",
		"e                        edit live policy for selected instance",
		"n                        create a new instance (choose Policy preset and OMP Config profile with Left/Right)",
		"s                        start VM, or stop running VM (stop asks confirmation)",
		"d                        destroy stopped instance (asks confirmation; host shares kept)",
		"c                        save selected running sandbox's OMP config as a TUI profile",
		"p                        manage OMP profiles (export or delete saved configs)",
		"x                        export a sandbox manifest (OMP profile + policy preset) to YAML",
		"r                        refresh instances and snapshots",
		"Up/Down or k/j           select instance",
		"?                        toggle this help",
		"q                        quit TUI without stopping any VM",
		"Ctrl+C                   quit TUI without stopping any VM",
		"Esc                      close help, cancel form, or answer No to confirmation",
		"",
		"All confirmations start at No; choose Yes explicitly or press y.",
		"The bottom action bar always lists context commands; (key label) means unavailable.",
		"Policy presets are chosen at creation and applied live from the Presets tab.",
		"OMP config profiles are copied into a new sandbox at first boot; OMP can edit its own copy.",
	}
}
