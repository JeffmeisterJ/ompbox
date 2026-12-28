package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/store"
)

type ompProfileForm struct {
	name        textinput.Model
	description textinput.Model
	focus       int
	err         string

	sourceInstance string
	config         string
	models         string
}

func newOMPProfileForm(width int, suggestedName, sourceInstance, config, models string) (*ompProfileForm, tea.Cmd) {
	inputWidth := width - 18
	if inputWidth < 16 {
		inputWidth = 16
	}
	f := &ompProfileForm{
		name:           newInput(inputWidth, store.MaxOMPProfileName),
		description:    newInput(inputWidth, store.MaxOMPProfileDesc),
		sourceInstance: sourceInstance,
		config:         config,
		models:         models,
	}
	f.name.Placeholder = "my-omp-config"
	if suggestedName != "" {
		f.name.SetValue(suggestedName)
	}
	f.description.Placeholder = "short description (optional)"
	return f, f.name.Focus()
}

func (f *ompProfileForm) setWidth(width int) {
	w := width - 18
	if w < 16 {
		w = 16
	}
	f.name.Width = w
	f.description.Width = w
}

func (f *ompProfileForm) moveFocus(delta int) tea.Cmd {
	if f.focus == 0 {
		f.name.Blur()
	} else {
		f.description.Blur()
	}
	f.focus = (f.focus + delta + 2) % 2
	if f.focus == 0 {
		return f.name.Focus()
	}
	return f.description.Focus()
}

func (f *ompProfileForm) updateFocused(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	if f.focus == 0 {
		f.name, cmd = f.name.Update(msg)
	} else {
		f.description, cmd = f.description.Update(msg)
	}
	return cmd
}

func (f *ompProfileForm) render(width int) []string {
	lines := []string{
		styleTitle.Render("Save sandbox OMP config as profile"),
		"",
		renderFormField(f.focus == 0, "Name", f.name.View()),
		renderFormField(f.focus == 1, "Description", f.description.View()),
		"",
	}
	lines = appendHintLines(lines, width,
		fmt.Sprintf("Read %d bytes config.yml and %d bytes models.yml from sandbox %q.", len(f.config), len(f.models), f.sourceInstance),
		"Profile name: [a-z0-9][a-z0-9_-]{0,31}.",
		"Saved in omp-profiles.json; the sandbox configs are not changed.",
		"The profile can be selected when creating a new sandbox or exported from OMP Profiles.",
	)
	if f.err != "" {
		lines = append(lines, "")
		lines = append(lines, wrapStyled("! "+f.err, width, styleError)...)
	}
	return wrapPlainLines(lines, width)
}

func suggestedOMPProfileName(base string, existing []store.OMPProfile) string {
	candidate := strings.ToLower(strings.TrimSpace(base))
	if candidate == "" {
		candidate = "omp-config"
	}
	var b strings.Builder
	lastDash := false
	for _, r := range candidate {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if !ok {
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
			continue
		}
		b.WriteRune(r)
		lastDash = r == '-'
	}
	candidate = strings.Trim(b.String(), "-")
	if candidate == "" {
		candidate = "omp-config"
	}
	if len(candidate) > store.MaxOMPProfileName {
		candidate = candidate[:store.MaxOMPProfileName]
	}
	used := make(map[string]bool, len(existing))
	for _, p := range existing {
		used[p.Name] = true
	}
	if !used[candidate] {
		return candidate
	}
	for i := 2; ; i++ {
		suffix := fmt.Sprintf("-%d", i)
		baseName := candidate
		if len(baseName)+len(suffix) > store.MaxOMPProfileName {
			baseName = baseName[:store.MaxOMPProfileName-len(suffix)]
		}
		name := baseName + suffix
		if !used[name] {
			return name
		}
	}
}

type ompExportForm struct {
	path       textinput.Model
	modelsPath textinput.Model
	focus      int
	hasModels  bool
	profile    store.OMPProfile
	err        string
}

func newOMPExportForm(width int, profile store.OMPProfile) (*ompExportForm, tea.Cmd) {
	inputWidth := width - 18
	if inputWidth < 16 {
		inputWidth = 16
	}
	cwd, err := os.Getwd()
	if err != nil || cwd == "" {
		cwd = "."
	}
	f := &ompExportForm{
		profile:   profile,
		path:      newInput(inputWidth, 512),
		hasModels: profile.ModelsConfig != "",
	}
	f.path.SetValue(filepath.Join(cwd, profile.Name+".yml"))
	if f.hasModels {
		f.modelsPath = newInput(inputWidth, 512)
		f.modelsPath.SetValue(filepath.Join(cwd, profile.Name+"-models.yml"))
	}
	return f, f.path.Focus()
}

func (f *ompExportForm) setWidth(width int) {
	w := width - 18
	if w < 16 {
		w = 16
	}
	f.path.Width = w
	if f.hasModels {
		f.modelsPath.Width = w
	}
}

func (f *ompExportForm) moveFocus(delta int) tea.Cmd {
	if !f.hasModels {
		return nil
	}
	if f.focus == 0 {
		f.path.Blur()
	} else {
		f.modelsPath.Blur()
	}
	f.focus = (f.focus + delta + 2) % 2
	if f.focus == 0 {
		return f.path.Focus()
	}
	return f.modelsPath.Focus()
}

func (f *ompExportForm) updateFocused(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	if f.focus == 0 || !f.hasModels {
		f.path, cmd = f.path.Update(msg)
	} else {
		f.modelsPath, cmd = f.modelsPath.Update(msg)
	}
	return cmd
}

func (f *ompExportForm) render(width int) []string {
	lines := []string{
		styleTitle.Render("Export OMP profile"),
		"",
		renderFormField(f.focus == 0, "Config path", f.path.View()),
	}
	if f.hasModels {
		lines = append(lines, renderFormField(f.focus == 1, "Models path", f.modelsPath.View()))
	}
	lines = append(lines, "")
	hints := []string{
		fmt.Sprintf("Profile %q: config.yml %d bytes, models.yml %d bytes.", f.profile.Name, len(f.profile.Config), len(f.profile.ModelsConfig)),
		"Relative paths resolve from the current directory; ~ is expanded.",
		"Existing files at the target paths are overwritten.",
	}
	if f.hasModels {
		hints = append(hints, "Tab switches between the config and models export paths.")
	}
	lines = appendHintLines(lines, width, hints...)
	if f.err != "" {
		lines = append(lines, "")
		lines = append(lines, wrapStyled("! "+f.err, width, styleError)...)
	}
	return wrapPlainLines(lines, width)
}

func expandExportPath(raw string) (string, error) {
	path := strings.TrimSpace(raw)
	if path == "" {
		return "", fmt.Errorf("export path is empty")
	}
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		if path == "~" {
			path = home
		} else {
			path = filepath.Join(home, path[2:])
		}
	}
	if !filepath.IsAbs(path) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		path = abs
	}
	return filepath.Clean(path), nil
}

type ompProfilesModel struct {
	dataRoot string
	width    int
	height   int

	profiles    []store.OMPProfile
	profilesErr string
	selected    int
	exportForm  *ompExportForm
	confirm     *confirmState
	help        bool

	actionErr     string
	statusMsg     string
	exitToManager bool
}

func newOMPProfilesModel(dataRoot string) *ompProfilesModel {
	m := &ompProfilesModel{dataRoot: dataRoot, width: 80, height: 24}
	m.reload()
	return m
}

func (m *ompProfilesModel) reload() {
	profiles, err := store.LoadOMPProfiles(m.dataRoot)
	if err != nil {
		m.profilesErr = err.Error()
	} else {
		m.profiles = profiles
		m.profilesErr = ""
	}
	m.selected = clampIndex(m.selected, len(m.profiles))
}

func (m *ompProfilesModel) setSize(width, height int) {
	m.width, m.height = width, height
	if m.exportForm != nil {
		m.exportForm.setWidth(frameInnerWidth(width))
	}
}

func (m *ompProfilesModel) selectedProfile() (store.OMPProfile, bool) {
	if len(m.profiles) == 0 {
		return store.OMPProfile{}, false
	}
	m.selected = clampIndex(m.selected, len(m.profiles))
	return m.profiles[m.selected], true
}

func (m *ompProfilesModel) Init() tea.Cmd { return nil }

func (m *ompProfilesModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	return m, m.update(msg)
}

func (m *ompProfilesModel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.setSize(msg.Width, msg.Height)
		return nil
	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return nil
}

func (m *ompProfilesModel) handleKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	if key == "ctrl+c" {
		return tea.Quit
	}
	if m.exportForm != nil {
		return m.handleExportFormKey(msg)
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
	case "esc":
		m.exitToManager = true
		return nil
	case "up", "k":
		m.selected = clampIndex(m.selected-1, len(m.profiles))
		return nil
	case "down", "j":
		m.selected = clampIndex(m.selected+1, len(m.profiles))
		return nil
	case "r":
		m.reload()
		m.actionErr = ""
		m.statusMsg = "OMP profiles refreshed"
		return nil
	case "e":
		return m.openExportForm()
	case "d":
		return m.confirmDelete()
	}
	return nil
}

func (m *ompProfilesModel) openExportForm() tea.Cmd {
	p, ok := m.selectedProfile()
	if !ok {
		m.statusMsg = "no OMP profile selected"
		return nil
	}
	form, cmd := newOMPExportForm(frameInnerWidth(m.width), p)
	m.exportForm = form
	m.actionErr = ""
	m.statusMsg = "export OMP profile " + p.Name
	return cmd
}

func (m *ompProfilesModel) handleExportFormKey(msg tea.KeyMsg) tea.Cmd {
	f := m.exportForm
	key := msg.String()
	if key == "ctrl+c" {
		return tea.Quit
	}
	switch key {
	case "esc":
		m.exportForm = nil
		m.statusMsg = "export cancelled"
		return nil
	case "tab":
		return f.moveFocus(1)
	case "shift+tab":
		return f.moveFocus(-1)
	case "enter":
		return m.submitExportForm()
	}
	return f.updateFocused(msg)
}

func (m *ompProfilesModel) submitExportForm() tea.Cmd {
	f := m.exportForm
	if f == nil {
		return nil
	}
	path, err := expandExportPath(f.path.Value())
	if err != nil {
		f.err = err.Error()
		return nil
	}
	modelsPath := ""
	if f.hasModels {
		modelsPath, err = expandExportPath(f.modelsPath.Value())
		if err != nil {
			f.err = err.Error()
			return nil
		}
		if modelsPath == path {
			f.err = "config and models export paths must be different"
			return nil
		}
	}
	if err := store.ExportOMPProfile(path, f.profile); err != nil {
		f.err = err.Error()
		return nil
	}
	if f.hasModels {
		if err := store.ExportOMPModels(modelsPath, f.profile); err != nil {
			f.err = err.Error()
			return nil
		}
	}
	m.exportForm = nil
	m.actionErr = ""
	if f.hasModels {
		m.statusMsg = "exported OMP profile " + f.profile.Name + " to " + path + " and " + modelsPath
	} else {
		m.statusMsg = "exported OMP profile " + f.profile.Name + " to " + path
	}
	return nil
}

func (m *ompProfilesModel) confirmDelete() tea.Cmd {
	p, ok := m.selectedProfile()
	if !ok {
		m.statusMsg = "no OMP profile selected"
		return nil
	}
	c := newConfirm(confirmOMPProfileDelete, "Delete OMP profile",
		fmt.Sprintf("Delete OMP profile %q?", p.Name),
		"Saved OMP config in omp-profiles.json will be removed.",
		"Existing sandboxes and their configs are not changed.",
	)
	c.name = p.Name
	m.confirm = c
	return nil
}

func (m *ompProfilesModel) handleConfirmKey(msg tea.KeyMsg) tea.Cmd {
	c := m.confirm
	switch msg.String() {
	case "q":
		return tea.Quit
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
		if isSpaceKey(msg.String()) {
			c.yes = !c.yes
		}
	}
	return nil
}

func (m *ompProfilesModel) applyConfirm() tea.Cmd {
	c := m.confirm
	if c == nil {
		return nil
	}
	m.confirm = nil
	if c.kind != confirmOMPProfileDelete {
		return nil
	}
	if _, err := store.DeleteOMPProfile(m.dataRoot, c.name); err != nil {
		m.actionErr = "delete OMP profile: " + err.Error()
		m.statusMsg = "OMP profile delete failed"
		return nil
	}
	m.actionErr = ""
	m.reload()
	m.statusMsg = "OMP profile deleted: " + c.name
	return nil
}

func (m *ompProfilesModel) View() string {
	return m.view()
}

func (m *ompProfilesModel) view() string {
	width, height := defaultSize(m.width, m.height)
	innerWidth := frameInnerWidth(width)
	status := m.statusLines(innerWidth)
	actions := m.actionButtons()
	capacity := menuBodyRows(width, height, nil, status, actions)
	var body []string
	switch {
	case m.help:
		body = wrapPlainLines(ompProfilesHelpLines(), innerWidth)
	case m.confirm != nil:
		body = m.confirm.render(innerWidth)
	case m.exportForm != nil:
		m.exportForm.setWidth(innerWidth)
		body = m.exportForm.render(innerWidth)
	default:
		body = m.listBody(innerWidth, capacity)
	}
	title := styleIconLavender.Render(iconPreset) + " " +
		styleBrand.Render("OMP//SANDBOX") +
		styleTitleSep.Render(" › ") +
		styleTitleBar.Render("OMP profiles")
	return composeFramedMenu(width, height, title, nil, body, status, actions)
}

func (m *ompProfilesModel) actionButtons() []actionButton {
	if m.help {
		return helpActionButtons()
	}
	if m.confirm != nil {
		return confirmActionButtons()
	}
	if m.exportForm != nil {
		actions := []actionButton{
			{Key: "Enter", Label: "Export", Enabled: true},
			{Key: "Esc", Label: "Cancel", Enabled: true},
			{Key: "Ctrl+C", Label: "Quit", Enabled: true},
		}
		if m.exportForm.hasModels {
			actions = append([]actionButton{{Key: "Tab/Shift+Tab", Label: "Field", Enabled: true}}, actions...)
		}
		return actions
	}
	has := len(m.profiles) > 0
	return []actionButton{
		{Key: "Up/Down", Label: "Select", Enabled: has},
		{Key: "e", Label: "Export", Enabled: has},
		{Key: "d", Label: "Delete", Enabled: has},
		{Key: "r", Label: "Refresh", Enabled: true},
		{Key: "Esc", Label: "Back", Enabled: true},
		{Key: "?", Label: "Help", Enabled: true},
		{Key: "q", Label: "Quit", Enabled: true},
	}
}

func (m *ompProfilesModel) statusLines(width int) []string {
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
	return lines
}

func (m *ompProfilesModel) listBody(width, capacity int) []string {
	if len(m.profiles) == 0 {
		return []string{
			styleHint.Render("No OMP profiles saved."),
			styleHint.Render("In the instance manager, select a running sandbox and press c to save its OMP config."),
		}
	}
	m.selected = clampIndex(m.selected, len(m.profiles))
	selected := m.profiles[m.selected]
	var desc []string
	if strings.TrimSpace(selected.Description) != "" {
		desc = append(desc, wrapStyled("  "+selected.Description, width, styleHint)...)
	}
	desc = append(desc, wrapStyled(fmt.Sprintf("  contents: config.yml %d bytes, models.yml %d bytes", len(selected.Config), len(selected.ModelsConfig)), width, styleHint)...)
	desc = append([]string{""}, desc...)
	tableBudget := capacity - len(desc) - 1
	if tableBudget < 2 {
		tableBudget = 2
	}
	rowsCap := tableBudget - 1
	if rowsCap < 1 {
		rowsCap = 1
	}
	start, end := window(len(m.profiles), m.selected, rowsCap)
	header := "  " + padRight("PROFILE", 22) + " " + padRight("SOURCE", 16) + " " +
		padRight("SIZE", 8) + " " + "CREATED"
	header += fmt.Sprintf("  [%d-%d of %d]", start+1, end, len(m.profiles))
	lines := []string{styleColumnHeader.Render(padANSI(truncateLine(header, width), width))}
	for i := start; i < end; i++ {
		p := m.profiles[i]
		marker := " "
		if i == m.selected {
			marker = ">"
		}
		source := p.SourceInstance
		if source == "" {
			source = "-"
		}
		created := "-"
		if !p.CreatedAt.IsZero() {
			created = p.CreatedAt.Local().Format("2006-01-02 15:04")
		}
		line := fmt.Sprintf("%s %s %s %s %s",
			marker,
			padRight(p.Name, 22),
			padRight(source, 16),
			padRight(fmt.Sprintf("%d B", len(p.Config)+len(p.ModelsConfig)), 8),
			created,
		)
		line = truncateLine(line, width)
		if i == m.selected {
			line = highlightRow(line, width)
		}
		lines = append(lines, line)
	}
	lines = append(lines, desc...)
	if len(lines) > capacity {
		lines = lines[:capacity]
	}
	return lines
}

func ompProfilesHelpLines() []string {
	return []string{
		styleTitle.Render("Keyboard help - OMP profiles"),
		"",
		"Up/Down or k/j  select profile",
		"e               export selected profile to a host file",
		"d               delete selected profile (asks confirmation)",
		"r               reload omp-profiles.json",
		"Esc             back to instance manager",
		"?               toggle this help",
		"q               quit TUI without stopping any VM",
		"Ctrl+C          quit TUI without stopping any VM",
		"",
		"Profiles capture both ~/.omp/agent/config.yml and ~/.omp/agent/models.yml.",
		"To save a profile, go back to the manager, select a running sandbox, and press c.",
		"When creating a sandbox, choose the profile on the OMP Config field with Left/Right.",
	}
}
