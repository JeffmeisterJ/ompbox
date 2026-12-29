package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/paths"
	"ompbox/internal/policy"
	"ompbox/internal/store"
)

func newInput(width, limit int) textinput.Model {
	ti := textinput.New()
	ti.Prompt = ""
	ti.Width = width
	ti.CharLimit = limit
	ti.TextStyle = styleInputText
	ti.PlaceholderStyle = stylePlaceholder
	ti.CompletionStyle = styleHint
	ti.Cursor.Style = styleCursor
	return ti
}

func renderFormField(focused bool, label, value string) string {
	marker := " "
	labelStyle := styleFieldLabel
	if focused {
		marker = styleAccent.Render(">")
		labelStyle = styleFieldFocus
	}
	return marker + " " + labelStyle.Render(padRight(label, 12)) + " " + value
}

func formRenderCapacity(rows int) int {
	if rows <= 0 {
		return 24
	}
	return rows
}

func compactFormHints(rows int) bool {
	return rows < 12
}

func appendHintLines(lines []string, width int, notes ...string) []string {
	for _, note := range notes {
		lines = append(lines, wrapStyled(note, width, styleHint)...)
	}
	return lines
}

// ---------------------------------------------------------------------------
// New instance form

type newInstanceForm struct {
	name, memory, vcpus, disk textinput.Model
	focus                     int
	submitting                bool
	err                       string

	presets    []policy.Preset
	presetIdx  int
	presetsErr string

	ompProfiles    []store.OMPProfile
	ompProfileIdx  int
	ompProfilesErr string
}

func newNewInstanceForm(width int) (*newInstanceForm, tea.Cmd) {
	inputWidth := width - 16
	if inputWidth < 12 {
		inputWidth = 12
	}
	f := &newInstanceForm{
		name:    newInput(inputWidth, 32),
		memory:  newInput(inputWidth, 8),
		vcpus:   newInput(inputWidth, 3),
		disk:    newInput(inputWidth, 5),
		presets: policy.BuiltinPresets(),
	}
	f.name.Placeholder = "sandbox"
	f.memory.SetValue("4096")
	f.vcpus.SetValue("2")
	f.disk.SetValue("20")
	f.selectDefaultPreset()
	return f, f.name.Focus()
}

func (f *newInstanceForm) selectDefaultPreset() {
	f.presetIdx = 0
	for i, p := range f.presets {
		if p.Name == "offline" {
			f.presetIdx = i
			return
		}
	}
}

// setPresets installs the available presets (built-ins plus saved custom ones)
// while preserving the current selection by name.
func (f *newInstanceForm) setPresets(presets []policy.Preset) {
	current := ""
	if p, ok := f.selectedPreset(); ok {
		current = p.Name
	}
	if len(presets) == 0 {
		presets = policy.BuiltinPresets()
	}
	f.presets = presets
	f.presetIdx = 0
	if current != "" {
		for i, p := range presets {
			if p.Name == current {
				f.presetIdx = i
				return
			}
		}
	}
	f.selectDefaultPreset()
}

func (f *newInstanceForm) selectedPreset() (policy.Preset, bool) {
	if len(f.presets) == 0 {
		return policy.Preset{}, false
	}
	f.presetIdx = clampIndex(f.presetIdx, len(f.presets))
	return f.presets[f.presetIdx], true
}

func (f *newInstanceForm) cyclePreset(delta int) {
	if len(f.presets) == 0 {
		return
	}
	f.presetIdx = (f.presetIdx + delta + len(f.presets)) % len(f.presets)
}

func (f *newInstanceForm) setOMPProfiles(profiles []store.OMPProfile, loadErr string) {
	current := ""
	if p, ok := f.selectedOMPProfile(); ok {
		current = p.Name
	}
	f.ompProfiles = profiles
	f.ompProfilesErr = loadErr
	f.ompProfileIdx = 0
	if current != "" {
		for i, p := range profiles {
			if p.Name == current {
				f.ompProfileIdx = i + 1
				return
			}
		}
	}
}

func (f *newInstanceForm) selectedOMPProfile() (store.OMPProfile, bool) {
	if f.ompProfileIdx <= 0 || len(f.ompProfiles) == 0 {
		return store.OMPProfile{}, false
	}
	f.ompProfileIdx = clampIndex(f.ompProfileIdx-1, len(f.ompProfiles)) + 1
	return f.ompProfiles[f.ompProfileIdx-1], true
}

func (f *newInstanceForm) cycleOMPProfile(delta int) {
	n := len(f.ompProfiles) + 1
	f.ompProfileIdx = (f.ompProfileIdx + delta + n) % n
}

func (f *newInstanceForm) setWidth(width int) {
	w := width - 16
	if w < 12 {
		w = 12
	}
	f.name.Width = w
	f.memory.Width = w
	f.vcpus.Width = w
	f.disk.Width = w
}

func (f *newInstanceForm) inputAt(i int) *textinput.Model {
	switch i {
	case 0:
		return &f.name
	case 1:
		return &f.memory
	case 2:
		return &f.vcpus
	default:
		return &f.disk
	}
}

func (f *newInstanceForm) moveFocus(delta int) tea.Cmd {
	if f.submitting {
		return nil
	}
	if f.focus < 4 {
		f.inputAt(f.focus).Blur()
	}
	f.focus = (f.focus + delta + 6) % 6
	if f.focus < 4 {
		return f.inputAt(f.focus).Focus()
	}
	return nil
}

func (f *newInstanceForm) updateFocused(msg tea.Msg) tea.Cmd {
	if f.submitting || f.focus >= 4 {
		return nil
	}
	inp := f.inputAt(f.focus)
	var cmd tea.Cmd
	*inp, cmd = inp.Update(msg)
	return cmd
}

func (f *newInstanceForm) render(width, rows int, dataRoot string) []string {
	rows = formRenderCapacity(rows)
	lines := []string{styleTitle.Render("New instance"), ""}
	presetName := "(none)"
	presetDesc := ""
	if p, ok := f.selectedPreset(); ok {
		presetName = p.Name
		presetDesc = p.Description
	}
	policyValue := styleInputText.Render(presetName) + "  " + styleHint.Render("(Left/Right)")
	ompName := "(image default)"
	ompDesc := ""
	if p, ok := f.selectedOMPProfile(); ok {
		ompName = p.Name
		ompDesc = p.Description
	}
	ompValue := styleInputText.Render(ompName) + "  " + styleHint.Render("(Left/Right)")
	lines = append(lines,
		renderFormField(f.focus == 0, "Name", f.name.View()),
		renderFormField(f.focus == 1, "Memory MiB", f.memory.View()),
		renderFormField(f.focus == 2, "vCPUs", f.vcpus.View()),
		renderFormField(f.focus == 3, "Disk GiB", f.disk.View()),
		renderFormField(f.focus == 4, "Policy", policyValue),
		renderFormField(f.focus == 5, "OMP Config", ompValue),
		"",
	)
	if presetDesc != "" {
		lines = append(lines, wrapStyled("  "+presetDesc, width, styleHint)...)
	}
	if ompDesc != "" {
		lines = append(lines, wrapStyled("  OMP profile: "+ompDesc, width, styleHint)...)
	}
	lines = appendHintLines(lines, width,
		"Guest image: "+paths.GuestImage(dataRoot),
		"Name must match [a-z0-9][a-z0-9_-]{0,31}; default is the next free sandbox name.",
		"Defaults: 4096 MiB RAM, 2 vCPUs, 20 GiB disk, offline policy.",
	)
	if f.presetsErr != "" {
		lines = append(lines, wrapStyled("! presets: "+f.presetsErr, width, styleError)...)
	}
	if f.ompProfilesErr != "" {
		lines = append(lines, wrapStyled("! OMP profiles: "+f.ompProfilesErr, width, styleError)...)
	}
	if f.submitting {
		lines = append(lines, "", styleStatus.Render("Creating instance ..."))
	}
	if f.err != "" {
		lines = append(lines, "")
		lines = append(lines, wrapStyled("! "+f.err, width, styleError)...)
	}
	if len(lines) <= rows {
		return wrapPlainLines(lines, width)
	}
	return wrapPlainLines(fitFormLines(lines, rows, f.err), width)
}

// ---------------------------------------------------------------------------
// Add filesystem share form

type shareForm struct {
	browser    *dirBrowser
	name       textinput.Model
	mode       policy.Mode
	focus      int // 0 source browser, 1 name, 2 mode
	nameEdited bool
	err        string
	useCWD     bool
	cwd        string
}

func newShareForm(width int, startDirs ...string) (*shareForm, tea.Cmd) {
	inputWidth := width - 18
	if inputWidth < 16 {
		inputWidth = 16
	}
	start := ""
	if len(startDirs) > 0 {
		start = strings.TrimSpace(startDirs[0])
	}
	cwd, _ := os.Getwd()
	f := &shareForm{
		browser: newDirBrowser(start),
		name:    newInput(inputWidth, 32),
		mode:    policy.RO,
		cwd:     cwd,
	}
	f.name.Placeholder = "generated from folder name"
	f.syncShareName()
	return f, nil
}

func (f *shareForm) setWidth(width int) {
	w := width - 18
	if w < 16 {
		w = 16
	}
	f.name.Width = w
}

func (f *shareForm) moveFocus(delta int) tea.Cmd {
	if f.focus == 1 {
		f.name.Blur()
	}
	f.focus = (f.focus + delta + 3) % 3
	if f.focus == 1 {
		return f.name.Focus()
	}
	return nil
}

func (f *shareForm) sourcePath() string {
	if f.useCWD {
		return policy.CWDSource
	}
	if f.browser == nil {
		return ""
	}
	return f.browser.dir
}

func (f *shareForm) useCWDSource() {
	f.useCWD = true
	if f.browser != nil {
		_ = f.browser.changeDir(f.cwd, "")
	}
	f.syncShareName()
}

func (f *shareForm) useDirectorySource() {
	f.useCWD = false
}

// syncShareName keeps an unedited name in step with the browsed directory.
func (f *shareForm) syncShareName() {
	if !f.nameEdited && f.browser != nil {
		f.name.SetValue(shareNameFromSource(f.browser.dir))
	}
}

func shareNameFromSource(source string) string {
	trimmed := strings.TrimSpace(source)
	if trimmed == "" {
		return ""
	}
	clean := filepath.Clean(trimmed)
	if clean == "/" || clean == "." {
		return ""
	}
	base := filepath.Base(clean)
	base = strings.ToLower(base)
	var b strings.Builder
	lastUnderscore := false
	for _, r := range base {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if !ok {
			if !lastUnderscore && b.Len() > 0 {
				b.WriteByte('-')
				lastUnderscore = true
			}
			continue
		}
		b.WriteRune(r)
		lastUnderscore = r == '-'
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

func (f *shareForm) render(width, rows int) []string {
	rows = formRenderCapacity(rows)
	modeValue := styleInputText.Render(string(f.mode)) + "   " + styleHint.Render("(Ctrl+T toggles)")
	if f.focus == 2 {
		modeValue = styleInputText.Render(string(f.mode)) + "   " + styleHint.Render("(space/Left/Right/Ctrl+T toggles)")
	}
	sourceMax := width - 13
	if sourceMax < 4 {
		sourceMax = 4
	}
	sourceLabel := truncateLeft(f.sourcePath(), sourceMax)
	if f.useCWD {
		sourceLabel = policy.CWDSource
		if f.cwd != "" {
			sourceLabel = policy.CWDSource + " → " + truncateLeft(f.cwd, max(1, sourceMax-len(policy.CWDSource)-3))
		}
	}
	sourceValue := styleInputText.Render(sourceLabel)
	lines := []string{styleTitle.Render("Add filesystem share")}
	if rows >= 8 {
		lines = append(lines, "")
	}
	lines = append(lines,
		renderFormField(f.focus == 1, "Name", f.name.View()),
		renderFormField(f.focus == 0, "Source", sourceValue),
	)
	trailing := []string{renderFormField(f.focus == 2, "Mode", modeValue)}
	if f.err != "" {
		trailing = append(trailing, "")
		trailing = append(trailing, wrapStyled("! "+f.err, width, styleError)...)
	}
	browserRows := rows - len(lines) - len(trailing)
	if browserRows > 8 {
		browserRows = 8
	}
	if browserRows < 0 {
		browserRows = 0
	}
	lines = append(lines, f.browser.render(width, browserRows, f.focus == 0)...)
	lines = append(lines, trailing...)

	hints := appendHintLines(nil, width,
		"Up/Down select · Enter open · Backspace parent · . hidden · c CWD special",
		"Tab uses source; Enter on Name or Mode adds the share. cwd resolves to the supervisor working directory.",
		"Guest path /mnt/omp/<name>; read-only and generated name by default.",
	)
	if compactFormHints(rows) && f.err != "" {
		hints = nil
	}
	remaining := rows - len(lines)
	if remaining > 0 && len(hints) > 0 {
		if remaining >= 2 {
			lines = append(lines, "")
			remaining--
		}
		if remaining > len(hints) {
			remaining = len(hints)
		}
		lines = append(lines, hints[:remaining]...)
	}
	if len(lines) > rows {
		lines = lines[:rows]
	}
	return wrapPlainLines(lines, width)
}

// ---------------------------------------------------------------------------
// Add network rule form

type networkForm struct {
	action    policy.NetworkAction
	isNetwork bool
	target    textinput.Model
	ports     textinput.Model
	focus     int // 0 action, 1 kind, 2 target, 3 ports
	editID    string
	err       string
}

func newNetworkForm(width int) (*networkForm, tea.Cmd) {
	inputWidth := width - 18
	if inputWidth < 16 {
		inputWidth = 16
	}
	f := &networkForm{
		action: policy.NetworkAllow,
		target: newInput(inputWidth, 512),
		ports:  newInput(inputWidth, 512),
		focus:  2,
	}
	f.ports.Placeholder = "0-65535 if blank; e.g. 443, 80,443, 8000-9000"
	f.syncPlaceholder()
	return f, f.target.Focus()
}

func newNetworkEditForm(width int, r policy.NetworkRule) (*networkForm, tea.Cmd) {
	f, cmd := newNetworkForm(width)
	f.editID = r.ID
	if r.Action != "" {
		f.action = r.Action
	}
	f.isNetwork = r.CIDR != ""
	if f.isNetwork {
		f.target.SetValue(r.CIDR)
	} else {
		f.target.SetValue(r.Host)
	}
	f.ports.SetValue(r.PortsString())
	f.syncPlaceholder()
	return f, cmd
}

func (f *networkForm) verb() string {
	if f.editID != "" {
		return "edit"
	}
	return "add"
}

func (f *networkForm) toggleAction() {
	if f.action == policy.NetworkDeny {
		f.action = policy.NetworkAllow
	} else {
		f.action = policy.NetworkDeny
	}
}

func (f *networkForm) toggleKind() {
	f.isNetwork = !f.isNetwork
	f.syncPlaceholder()
}

func (f *networkForm) syncPlaceholder() {
	if f.isNetwork {
		f.target.Placeholder = "172.16.0.0/16 or 0.0.0.0/0"
	} else {
		f.target.Placeholder = "example.com, *.example.com, 172.16.44.107"
	}
}

func (f *networkForm) setWidth(width int) {
	w := width - 18
	if w < 16 {
		w = 16
	}
	f.target.Width = w
	f.ports.Width = w
}

func (f *networkForm) inputAt(i int) *textinput.Model {
	if i == 2 {
		return &f.target
	}
	return &f.ports
}

func (f *networkForm) moveFocus(delta int) tea.Cmd {
	if f.focus >= 2 {
		f.inputAt(f.focus).Blur()
	}
	f.focus = (f.focus + delta + 4) % 4
	if f.focus >= 2 {
		return f.inputAt(f.focus).Focus()
	}
	return nil
}

func (f *networkForm) render(width, rows int) []string {
	rows = formRenderCapacity(rows)
	action := "Allow"
	if f.action == policy.NetworkDeny {
		action = "Deny"
	}
	kind := "Host"
	examples := "Host target: hostname, *.wildcard, or exact IPv4 such as 172.16.44.107."
	if f.isNetwork {
		kind = "Network"
		examples = "Network target: IPv4 CIDR such as 0.0.0.0/0, 172.16.0.0/16, or 127.0.0.1/32."
	}
	actionLine := renderFormField(f.focus == 0, "Action",
		styleInputText.Render(action)+"  "+styleHint.Render("(Ctrl+A)"))
	kindLine := renderFormField(f.focus == 1, "Kind",
		styleInputText.Render(kind)+"  "+styleHint.Render("(Ctrl+T)"))
	targetLine := renderFormField(f.focus == 2, "Target", f.target.View())
	portsLine := renderFormField(f.focus == 3, "Ports", f.ports.View())
	title := "Add network rule"
	if f.editID != "" {
		title = "Edit network rule"
	}
	lines := []string{
		styleTitle.Render(title),
		"",
		actionLine,
		kindLine,
		targetLine,
		portsLine,
		"",
	}
	if !compactFormHints(rows) {
		lines = appendHintLines(lines, width,
			examples,
			"Precedence: host rules override network rules; within each layer deny beats allow.",
			"Unmatched traffic is denied. Ports: comma/space separated ports or ranges (0-65535); blank = 0-65535. Default: allow, host.",
		)
	}
	return wrapPlainLines(fitFormLines(lines, rows, f.err), width)
}

// parseNewInstanceValues parses and validates the New form's numeric fields.
func parseNewInstanceValues(f *newInstanceForm) (int, int, int, error) {
	mem, err := strconv.Atoi(strings.TrimSpace(f.memory.Value()))
	if err != nil {
		return 0, 0, 0, fmt.Errorf("memory MiB must be an integer")
	}
	vcpus, err := strconv.Atoi(strings.TrimSpace(f.vcpus.Value()))
	if err != nil {
		return 0, 0, 0, fmt.Errorf("vCPUs must be an integer")
	}
	disk, err := strconv.Atoi(strings.TrimSpace(f.disk.Value()))
	if err != nil {
		return 0, 0, 0, fmt.Errorf("disk GiB must be an integer")
	}
	return mem, vcpus, disk, nil
}
