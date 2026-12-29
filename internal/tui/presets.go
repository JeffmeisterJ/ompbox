package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/policy"
	"ompbox/internal/store"
)

// ---------------------------------------------------------------------------
// Preset save form

type presetForm struct {
	name        textinput.Model
	description textinput.Model
	focus       int
	err         string
}

func newPresetForm(width int, suggestedName string) (*presetForm, tea.Cmd) {
	inputWidth := width - 18
	if inputWidth < 16 {
		inputWidth = 16
	}
	f := &presetForm{
		name:        newInput(inputWidth, policy.MaxPresetName),
		description: newInput(inputWidth, policy.MaxPresetDesc),
	}
	f.name.Placeholder = "my-preset"
	if suggestedName != "" {
		f.name.SetValue(suggestedName)
	}
	f.description.Placeholder = "short description (optional)"
	return f, f.name.Focus()
}

func (f *presetForm) setWidth(width int) {
	w := width - 18
	if w < 16 {
		w = 16
	}
	f.name.Width = w
	f.description.Width = w
}

func (f *presetForm) moveFocus(delta int) tea.Cmd {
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

func (f *presetForm) render(width int, current policy.Policy, rows int) []string {
	rows = formRenderCapacity(rows)
	lines := []string{
		styleTitle.Render("Save policy as preset"),
		"",
		renderFormField(f.focus == 0, "Name", f.name.View()),
		renderFormField(f.focus == 1, "Description", f.description.View()),
		"",
	}
	if !compactFormHints(rows) {
		lines = appendHintLines(lines, width,
			fmt.Sprintf("Saves current policy: %d share(s), %d network rule(s), %d port forward(s), %d USB rule(s).",
				len(current.Shares), len(current.Network), len(current.PortForwards), len(current.USB)),
			"Preset name: [a-z0-9][a-z0-9_-]{0,31}.",
			"Saved with your config in presets.json; share paths are kept and checked on apply.",
		)
	}
	return wrapPlainLines(fitFormLines(lines, rows, f.err), width)
}

// ---------------------------------------------------------------------------
// Presets tab state/actions

func suggestedPresetName(base string, existing []policy.Preset) string {
	candidate := strings.ToLower(strings.TrimSpace(base))
	if candidate == "" {
		candidate = "custom"
	}
	// Normalize to the preset name alphabet.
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
		candidate = "custom"
	}
	if len(candidate) > policy.MaxPresetName {
		candidate = candidate[:policy.MaxPresetName]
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
		if len(baseName)+len(suffix) > policy.MaxPresetName {
			baseName = baseName[:policy.MaxPresetName-len(suffix)]
		}
		name := baseName + suffix
		if !used[name] {
			return name
		}
	}
}

func (m *policyModel) reloadPresets() {
	presets, err := store.ListPresets(m.dataRoot)
	if err != nil {
		m.presets = policy.BuiltinPresets()
		m.presetsErr = err.Error()
	} else {
		m.presets = presets
		m.presetsErr = ""
	}
	m.presetSel = clampIndex(m.presetSel, len(m.presets))
}

func (m *policyModel) selectedPreset() (policy.Preset, bool) {
	if len(m.presets) == 0 {
		return policy.Preset{}, false
	}
	m.presetSel = clampIndex(m.presetSel, len(m.presets))
	return m.presets[m.presetSel], true
}

func (m *policyModel) selectPreset(name string) {
	for i, p := range m.presets {
		if p.Name == name {
			m.presetSel = i
			return
		}
	}
}

func policyCountsLine(p policy.Policy) string {
	return fmt.Sprintf("%d share(s), %d network rule(s), %d port forward(s), %d USB rule(s)",
		len(p.Shares), len(p.Network), len(p.PortForwards), len(p.USB))
}

func (m *policyModel) openSavePresetForm() tea.Cmd {
	if m.anyBusy() {
		m.statusMsg = "request in progress; wait before saving a preset"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot save preset: policy snapshot not loaded"
		m.statusMsg = "save preset blocked"
		return nil
	}
	suggested := suggestedPresetName(m.name, m.presets)
	form, cmd := newPresetForm(m.width, suggested)
	m.presetForm = form
	m.statusMsg = "save current policy as preset"
	return cmd
}

func (m *policyModel) handlePresetFormKey(msg tea.KeyMsg) tea.Cmd {
	f := m.presetForm
	key := msg.String()
	switch key {
	case "esc":
		m.presetForm = nil
		m.statusMsg = "save preset cancelled"
		return nil
	case "tab":
		return f.moveFocus(1)
	case "shift+tab":
		return f.moveFocus(-1)
	case "enter":
		return m.submitPresetForm()
	}
	var cmd tea.Cmd
	if f.focus == 0 {
		f.name, cmd = f.name.Update(msg)
	} else {
		f.description, cmd = f.description.Update(msg)
	}
	return cmd
}

func (m *policyModel) setPresetFormError(err error) tea.Cmd {
	if m.presetForm != nil {
		m.presetForm.err = err.Error()
	}
	m.actionErr = "save preset: " + err.Error()
	m.statusMsg = "preset validation failed"
	return nil
}

func (m *policyModel) submitPresetForm() tea.Cmd {
	f := m.presetForm
	if f == nil {
		return nil
	}
	if !m.hasSnapshot {
		return m.setPresetFormError(fmt.Errorf("policy snapshot not loaded yet"))
	}
	f.err = ""
	pol := m.snapshot.Policy.Clone()
	pol.Generation = 0
	preset := policy.Preset{
		Name:        strings.TrimSpace(f.name.Value()),
		Description: f.description.Value(),
		Policy:      pol,
	}
	normalized, err := policy.NormalizePreset(preset)
	if err != nil {
		return m.setPresetFormError(err)
	}
	if _, err := store.SaveCustomPreset(m.dataRoot, normalized); err != nil {
		return m.setPresetFormError(err)
	}
	m.presetForm = nil
	m.actionErr = ""
	m.reloadPresets()
	m.selectPreset(normalized.Name)
	m.statusMsg = "preset saved: " + normalized.Name
	return nil
}

func (m *policyModel) confirmApplyPreset() tea.Cmd {
	if m.anyBusy() {
		m.statusMsg = "request in progress; wait before applying a preset"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot apply preset: policy snapshot not loaded"
		m.statusMsg = "apply preset blocked"
		return nil
	}
	preset, ok := m.selectedPreset()
	if !ok {
		m.statusMsg = "no preset selected"
		return nil
	}
	c := newConfirm(confirmApplyPreset, "Apply policy preset",
		fmt.Sprintf("Replace policy for instance %q with preset %q?", m.name, preset.Name),
		"Current: "+policyCountsLine(m.snapshot.Policy)+". Preset: "+policyCountsLine(preset.Policy)+".",
		"Grants not present in the preset will be revoked; active flows close immediately.",
		"If the VM is running, the preset is applied live. Processes using removed shares may be killed.",
	)
	c.presetName = preset.Name
	c.presetPolicy = preset.Policy.Clone()
	m.confirm = c
	return nil
}

func (m *policyModel) confirmDeletePreset() tea.Cmd {
	if m.anyBusy() {
		m.statusMsg = "request in progress; wait before deleting a preset"
		return nil
	}
	preset, ok := m.selectedPreset()
	if !ok {
		m.statusMsg = "no preset selected"
		return nil
	}
	if preset.Builtin {
		m.statusMsg = "built-in preset cannot be deleted"
		return nil
	}
	c := newConfirm(confirmPresetDelete, "Delete custom preset",
		fmt.Sprintf("Delete custom preset %q?", preset.Name),
		"Saved policy data in preset will be removed from presets.json.",
		"Instance policies already created from this preset are not changed.",
	)
	c.presetName = preset.Name
	m.confirm = c
	return nil
}

func (m *policyModel) deletePreset(name string) tea.Cmd {
	if _, err := store.DeleteCustomPreset(m.dataRoot, name); err != nil {
		m.actionErr = "delete preset: " + err.Error()
		m.statusMsg = "preset delete failed"
		return nil
	}
	m.actionErr = ""
	m.reloadPresets()
	m.statusMsg = "preset deleted: " + name
	return nil
}

func (m *policyModel) presetsBody(width, capacity int) []string {
	var lines []string
	if m.presetsErr != "" {
		lines = append(lines, wrapStyled("✖ presets: "+m.presetsErr, width, styleError)...)
	}
	presets := m.presets
	if len(presets) == 0 {
		lines = append(lines, styleHint.Render("No presets available. Press s to save the current policy."))
		return lines
	}
	m.presetSel = clampIndex(m.presetSel, len(presets))
	selected := presets[m.presetSel]
	var desc []string
	if strings.TrimSpace(selected.Description) != "" {
		desc = append([]string{""}, wrapStyled("  "+selected.Description, width, styleHint)...)
	}
	// Reserve room for the error, selected preset description, table header,
	// and at least one preset row.
	tableBudget := capacity - len(lines) - len(desc) - 1
	if tableBudget < 2 {
		tableBudget = 2
	}
	rowsCap := tableBudget - 1
	if rowsCap < 1 {
		rowsCap = 1
	}
	start, end := window(len(presets), m.presetSel, rowsCap)
	header := "  " + padRight("PRESET", 22) + " " + padRight("ORIGIN", 8) + " " +
		padRight("FS", 3) + " " + padRight("NET", 4) + " " + padRight("FWD", 4) + " " + "USB"
	header += fmt.Sprintf("  [%d-%d of %d]", start+1, end, len(presets))
	lines = append(lines, styleColumnHeader.Render(padANSI(truncateLine(header, width), width)))
	for i := start; i < end; i++ {
		p := presets[i]
		origin := "custom"
		if p.Builtin {
			origin = "built-in"
		}
		marker := " "
		if i == m.presetSel {
			marker = ">"
		}
		line := fmt.Sprintf("%s %s %s %3d %4d %4d %3d",
			marker,
			padRight(p.Name, 22),
			padRight(origin, 8),
			len(p.Policy.Shares),
			len(p.Policy.Network),
			len(p.Policy.PortForwards),
			len(p.Policy.USB),
		)
		line = truncateLine(line, width)
		if i == m.presetSel {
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
