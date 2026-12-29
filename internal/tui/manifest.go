package tui

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/policy"
	"ompbox/internal/setup"
	"ompbox/internal/store"
)

// manifestExportModel exports a sandbox manifest (OMP config/models + policy
// preset) to a YAML file. It lists OMP profiles and custom presets; the
// selected pair is combined into a manifest and written atomically.
type manifestExportModel struct {
	dataRoot string
	width    int
	height   int

	profiles   []store.OMPProfile
	presets    []policy.Preset
	profileSel int
	presetSel  int
	focus      int // 0 profile list, 1 preset list, 2 path field

	path   textinput.Model
	err    string
	loaded bool

	profilesErr string
	presetsErr  string
	actionErr   string
	statusMsg   string
	help        bool

	exitToManager bool
}

func newManifestExportModel(dataRoot string) *manifestExportModel {
	m := &manifestExportModel{dataRoot: dataRoot, width: 80, height: 24}
	m.reload()
	return m
}

func (m *manifestExportModel) reload() {
	profiles, err := store.LoadOMPProfiles(m.dataRoot)
	if err != nil {
		m.profilesErr = err.Error()
	} else {
		m.profiles = profiles
		m.profilesErr = ""
	}
	presets, err := store.LoadCustomPresets(m.dataRoot)
	if err != nil {
		m.presetsErr = err.Error()
	} else {
		m.presets = presets
		m.presetsErr = ""
	}
	m.profileSel = clampIndex(m.profileSel, len(m.profiles))
	m.presetSel = clampIndex(m.presetSel, len(m.presets))
	if m.path.Value() == "" {
		cwd, err := os.Getwd()
		if err != nil || cwd == "" {
			cwd = "."
		}
		name := "sandbox.yaml"
		if p, ok := m.selectedProfile(); ok {
			name = p.Name + "-sandbox.yaml"
		}
		m.path = newInput(64, 512)
		m.path.SetValue(filepath.Join(cwd, name))
		m.loaded = true
	}
}

func (m *manifestExportModel) setSize(width, height int) {
	m.width, m.height = width, height
	if m.path.Value() != "" {
		w := frameInnerWidth(width) - 18
		if w < 16 {
			w = 16
		}
		m.path.Width = w
	}
}

func (m *manifestExportModel) selectedProfile() (store.OMPProfile, bool) {
	if len(m.profiles) == 0 {
		return store.OMPProfile{}, false
	}
	m.profileSel = clampIndex(m.profileSel, len(m.profiles))
	return m.profiles[m.profileSel], true
}

func (m *manifestExportModel) selectedPreset() (policy.Preset, bool) {
	if len(m.presets) == 0 {
		return policy.Preset{}, false
	}
	m.presetSel = clampIndex(m.presetSel, len(m.presets))
	return m.presets[m.presetSel], true
}

func (m *manifestExportModel) Init() tea.Cmd { return nil }

func (m *manifestExportModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	return m, m.update(msg)
}

func (m *manifestExportModel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.setSize(msg.Width, msg.Height)
		return nil
	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return nil
}

func (m *manifestExportModel) handleKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	if key == "ctrl+c" {
		return tea.Quit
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
	if m.focus == 2 {
		switch key {
		case "esc":
			m.focus = 0
			return nil
		case "enter":
			return m.submit()
		case "tab":
			m.focus = 0
			return nil
		case "shift+tab":
			m.focus = 1
			return nil
		}
		var cmd tea.Cmd
		m.path, cmd = m.path.Update(msg)
		return cmd
	}
	switch key {
	case "q":
		return tea.Quit
	case "?":
		m.help = true
		return nil
	case "esc":
		m.exitToManager = true
		return nil
	case "r":
		m.reload()
		m.actionErr = ""
		m.statusMsg = "manifest export refreshed"
		return nil
	case "tab", "shift+tab":
		if key == "tab" {
			m.focus = (m.focus + 1) % 3
		} else {
			m.focus = (m.focus + 2) % 3
		}
		return nil
	case "up", "k":
		if m.focus == 0 {
			m.profileSel = clampIndex(m.profileSel-1, len(m.profiles))
		} else {
			m.presetSel = clampIndex(m.presetSel-1, len(m.presets))
		}
		return nil
	case "down", "j":
		if m.focus == 0 {
			m.profileSel = clampIndex(m.profileSel+1, len(m.profiles))
		} else {
			m.presetSel = clampIndex(m.presetSel+1, len(m.presets))
		}
		return nil
	case "enter":
		if m.focus == 0 {
			m.focus = 1
			return nil
		}
		if m.focus == 1 {
			m.focus = 2
			return nil
		}
		return m.submit()
	}
	return nil
}

func (m *manifestExportModel) submit() tea.Cmd {
	profile, ok := m.selectedProfile()
	if !ok {
		m.actionErr = "no OMP profile selected"
		m.statusMsg = "export blocked"
		return nil
	}
	preset, ok := m.selectedPreset()
	if !ok {
		m.actionErr = "no custom preset selected"
		m.statusMsg = "export blocked"
		return nil
	}
	path, err := expandExportPath(m.path.Value())
	if err != nil {
		m.actionErr = "export path: " + err.Error()
		m.statusMsg = "export blocked"
		return nil
	}
	manifest := setup.Build(profile, preset)
	if err := setup.Write(path, manifest); err != nil {
		m.actionErr = "write manifest: " + err.Error()
		m.statusMsg = "export failed"
		return nil
	}
	m.actionErr = ""
	m.statusMsg = "exported manifest " + profile.Name + " + " + preset.Name + " to " + path
	return nil
}

func (m *manifestExportModel) View() string {
	return m.view()
}

func (m *manifestExportModel) view() string {
	width, height := defaultSize(m.width, m.height)
	innerWidth := frameInnerWidth(width)
	status := m.statusLines(innerWidth)
	actions := m.actionButtons()
	capacity := menuBodyRows(width, height, nil, status, actions)
	var body []string
	switch {
	case m.help:
		body = wrapPlainLines(manifestExportHelpLines(), innerWidth)
	default:
		body = m.listBody(innerWidth, capacity)
	}
	title := styleIconLavender.Render(iconPreset) + " " +
		styleBrand.Render("OMP//SANDBOX") +
		styleTitleSep.Render(" › ") +
		styleTitleBar.Render("Export sandbox manifest")
	return composeFramedMenu(width, height, title, nil, body, status, actions)
}

func (m *manifestExportModel) statusLines(width int) []string {
	var lines []string
	if m.statusMsg != "" {
		lines = append(lines, wrapStyled("● status: "+m.statusMsg, width, styleStatus)...)
	}
	if m.actionErr != "" {
		lines = append(lines, wrapStyled("✖ ERROR: "+m.actionErr, width, styleError)...)
	}
	if m.profilesErr != "" {
		lines = append(lines, wrapStyled("✖ OMP profiles: "+m.profilesErr, width, styleError)...)
	}
	if m.presetsErr != "" {
		lines = append(lines, wrapStyled("✖ presets: "+m.presetsErr, width, styleError)...)
	}
	return lines
}

func (m *manifestExportModel) actionButtons() []actionButton {
	if m.help {
		return helpActionButtons()
	}
	if m.focus == 2 {
		return []actionButton{
			{Key: "Enter", Label: "Export", Enabled: true},
			{Key: "Esc", Label: "Lists", Enabled: true},
			{Key: "Ctrl+C", Label: "Quit", Enabled: true},
		}
	}
	hasProfiles := len(m.profiles) > 0
	hasPresets := len(m.presets) > 0
	return []actionButton{
		{Key: "Up/Down", Label: "Select", Enabled: hasProfiles || hasPresets},
		{Key: "Tab", Label: "Field", Enabled: true},
		{Key: "Enter", Label: "Next", Enabled: hasProfiles && hasPresets},
		{Key: "r", Label: "Refresh", Enabled: true},
		{Key: "Esc", Label: "Back", Enabled: true},
		{Key: "?", Label: "Help", Enabled: true},
		{Key: "q", Label: "Quit", Enabled: true},
	}
}

func (m *manifestExportModel) listBody(width, capacity int) []string {
	if !m.loaded {
		m.reload()
	}
	profileRows := make([]string, 0, len(m.profiles))
	for _, p := range m.profiles {
		profileRows = append(profileRows, fmt.Sprintf("%s (%d B config, %d B models)", p.Name, len(p.Config), len(p.ModelsConfig)))
	}
	presetRows := make([]string, 0, len(m.presets))
	for _, p := range m.presets {
		presetRows = append(presetRows, fmt.Sprintf("%s (%d shares, %d net, %d usb)", p.Name, len(p.Policy.Shares), len(p.Policy.Network), len(p.Policy.USB)))
	}
	reserved := 1
	if m.focus == 2 {
		reserved += 2
	}
	listBudget := capacity - reserved
	if listBudget < 4 {
		listBudget = 4
	}
	half := listBudget / 2
	var lines []string
	lines = append(lines, m.sectionBody("OMP profiles", profileRows, m.profileSel, m.focus == 0, width, half)...)
	lines = append(lines, m.sectionBody("Custom presets", presetRows, m.presetSel, m.focus == 1, width, listBudget-len(lines))...)
	if m.focus == 2 {
		lines = append(lines, "")
		lines = append(lines, wrapPlainLines([]string{renderFormField(true, "Path", m.path.View())}, width)...)
	}
	if len(lines) > capacity {
		lines = lines[:capacity]
	}
	return lines
}

func (m *manifestExportModel) sectionBody(title string, rows []string, sel int, focused bool, width, budget int) []string {
	header := styleColumnHeader.Render(padANSI(truncateLine(title, width), width))
	out := []string{header}
	if budget < 2 {
		budget = 2
	}
	if len(rows) == 0 {
		return append(out, styleHint.Render("  (none; choose another list or return with Esc)"))
	}
	sel = clampIndex(sel, len(rows))
	rowsCap := budget - 1
	if rowsCap < 1 {
		rowsCap = 1
	}
	start, end := window(len(rows), sel, rowsCap)
	for i := start; i < end; i++ {
		marker := " "
		if i == sel {
			marker = ">"
		}
		line := fmt.Sprintf("%s %s", marker, truncateLine(rows[i], width))
		if i == sel && focused {
			line = highlightRow(line, width)
		}
		out = append(out, line)
	}
	return out
}

func manifestExportHelpLines() []string {
	return []string{
		styleTitle.Render("Keyboard help - export sandbox manifest"),
		"",
		"Up/Down or k/j  select profile or preset (focus follows Tab)",
		"Tab/Shift+Tab   cycle profile list, preset list, path field",
		"Enter          move to the next field; export from the path field",
		"r                reload omp-profiles.json and presets.json",
		"Esc              path field: back to lists; lists: back to manager",
		"?                toggle this help",
		"q                quit TUI without stopping any VM",
		"Ctrl+C           quit TUI without stopping any VM",
		"",
		"Exports one OMP profile plus one custom preset as a sandbox manifest YAML.",
		"Run `ompbox import MANIFEST.yaml` to install both without rebuilding the image.",
	}
}
