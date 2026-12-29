package tui

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
)

// portForwardForm edits one host-loopback to guest-TCP mapping.
type portForwardForm struct {
	hostPort     textinput.Model
	guestAddress textinput.Model
	guestPort    textinput.Model
	focus        int
	editID       string
	err          string
}

func newPortForwardForm(width int) (*portForwardForm, tea.Cmd) {
	inputWidth := width - 18
	if inputWidth < 16 {
		inputWidth = 16
	}
	f := &portForwardForm{
		hostPort:     newInput(inputWidth, 5),
		guestAddress: newInput(inputWidth, 64),
		guestPort:    newInput(inputWidth, 5),
	}
	f.hostPort.Placeholder = "18080"
	f.guestAddress.SetValue("127.0.0.1")
	f.guestPort.Placeholder = "8000"
	return f, f.hostPort.Focus()
}

func newPortForwardEditForm(width int, forward policy.PortForward) (*portForwardForm, tea.Cmd) {
	f, cmd := newPortForwardForm(width)
	f.editID = forward.ID
	f.hostPort.SetValue(strconv.Itoa(forward.HostPort))
	f.guestAddress.SetValue(forward.GuestAddress)
	f.guestPort.SetValue(strconv.Itoa(forward.GuestPort))
	return f, cmd
}

func (f *portForwardForm) setWidth(width int) {
	w := width - 18
	if w < 16 {
		w = 16
	}
	f.hostPort.Width = w
	f.guestAddress.Width = w
	f.guestPort.Width = w
}

func (f *portForwardForm) inputAt(i int) *textinput.Model {
	switch i {
	case 0:
		return &f.hostPort
	case 1:
		return &f.guestAddress
	default:
		return &f.guestPort
	}
}

func (f *portForwardForm) moveFocus(delta int) tea.Cmd {
	f.inputAt(f.focus).Blur()
	f.focus = (f.focus + delta + 3) % 3
	return f.inputAt(f.focus).Focus()
}

func (f *portForwardForm) render(width int) []string {
	title := iconBolt + " Add local port forward"
	if f.editID != "" {
		title = iconBolt + " Edit local port forward"
	}
	lines := []string{
		styleTitle.Render(title),
		"",
		renderFormField(f.focus == 0, "Host port", f.hostPort.View()),
		renderFormField(f.focus == 1, "Guest address", f.guestAddress.View()),
		renderFormField(f.focus == 2, "Guest port", f.guestPort.View()),
		"",
	}
	lines = appendHintLines(lines, width,
		"Host side always listens on 127.0.0.1; guest address is an IPv4 endpoint inside the VM.",
		"Example: host 18080 -> guest 127.0.0.1:8000 for a local MCP server.",
		"Enter submits; Escape cancels. The VM must be running for the listener to become active.",
	)
	if f.err != "" {
		lines = append(lines, "")
		lines = append(lines, wrapStyled("! "+f.err, width, styleError)...)
	}
	return wrapPlainLines(lines, width)
}

func (m *policyModel) openPortForwardForm() tea.Cmd {
	if m.busy["net"] {
		m.statusMsg = "network request in progress; add disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot add port forward: policy snapshot not loaded yet"
		m.statusMsg = "add forward blocked"
		return nil
	}
	if len(m.snapshot.Policy.PortForwards) >= policy.MaxPortForwards {
		m.actionErr = fmt.Sprintf("cannot add port forward: limit %d reached", policy.MaxPortForwards)
		m.statusMsg = "add forward blocked"
		return nil
	}
	form, cmd := newPortForwardForm(m.width)
	m.forwardForm = form
	m.networkSection = 1
	m.statusMsg = "add local port forward"
	return cmd
}

func (m *policyModel) openEditPortForwardForm() tea.Cmd {
	if m.busy["net"] {
		m.statusMsg = "network request in progress; edit disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot edit port forward: policy snapshot not loaded yet"
		m.statusMsg = "edit forward blocked"
		return nil
	}
	forwards := m.snapshot.Policy.PortForwards
	if len(forwards) == 0 {
		m.statusMsg = "no port forward selected"
		return nil
	}
	m.forwardSel = clampIndex(m.forwardSel, len(forwards))
	form, cmd := newPortForwardEditForm(m.width, forwards[m.forwardSel])
	m.forwardForm = form
	m.networkSection = 1
	m.statusMsg = "edit local port forward"
	return cmd
}

func (m *policyModel) handlePortForwardFormKey(msg tea.KeyMsg) tea.Cmd {
	f := m.forwardForm
	key := msg.String()
	if key == "ctrl+c" {
		return m.quit()
	}
	switch key {
	case "esc":
		m.forwardForm = nil
		m.statusMsg = "port forward edit cancelled"
		return nil
	case "tab", "down":
		return f.moveFocus(1)
	case "shift+tab", "up":
		return f.moveFocus(-1)
	case "enter":
		return m.submitPortForwardForm()
	default:
		var cmd tea.Cmd
		input := f.inputAt(f.focus)
		*input, cmd = input.Update(msg)
		return cmd
	}
}

func (m *policyModel) setPortForwardFormError(err error) tea.Cmd {
	if m.forwardForm != nil {
		m.forwardForm.err = err.Error()
	}
	m.actionErr = "port forward: " + err.Error()
	m.statusMsg = "validation failed"
	return nil
}

func (m *policyModel) submitPortForwardForm() tea.Cmd {
	f := m.forwardForm
	if f == nil {
		return nil
	}
	if m.busy["net"] {
		m.statusMsg = "network request in progress; wait for it"
		return nil
	}
	if !m.hasSnapshot {
		return m.setPortForwardFormError(errors.New("policy snapshot not loaded yet"))
	}
	f.err = ""
	hostPort, err := strconv.Atoi(strings.TrimSpace(f.hostPort.Value()))
	if err != nil {
		return m.setPortForwardFormError(errors.New("host port must be an integer"))
	}
	guestPort, err := strconv.Atoi(strings.TrimSpace(f.guestPort.Value()))
	if err != nil {
		return m.setPortForwardFormError(errors.New("guest port must be an integer"))
	}
	forward := policy.PortForward{HostPort: hostPort, GuestAddress: strings.TrimSpace(f.guestAddress.Value()), GuestPort: guestPort}
	norm, err := policy.NormalizePortForward(forward)
	if err != nil {
		return m.setPortForwardFormError(err)
	}
	for _, existing := range m.snapshot.Policy.PortForwards {
		if existing.ID == f.editID {
			continue
		}
		if existing.HostPort != norm.HostPort {
			continue
		}
		if f.editID == "" && policy.SamePortForward(existing, norm) {
			m.forwardForm = nil
			m.actionErr = ""
			m.statusMsg = "port forward already exists; no change"
			return nil
		}
		return m.setPortForwardFormError(fmt.Errorf("host port %d is already forwarded", norm.HostPort))
	}
	if f.editID != "" {
		for _, existing := range m.snapshot.Policy.PortForwards {
			if existing.ID == f.editID && policy.SamePortForward(existing, norm) {
				m.forwardForm = nil
				m.actionErr = ""
				m.statusMsg = "port forward unchanged"
				return nil
			}
		}
	}
	if f.editID == "" && len(m.snapshot.Policy.PortForwards) >= policy.MaxPortForwards {
		return m.setPortForwardFormError(fmt.Errorf("limit of %d port forwards reached", policy.MaxPortForwards))
	}
	m.networkSection = 1
	m.forwardForm = nil
	if f.editID != "" {
		return m.launchMutation("net", "updatePortForward", "update port forward "+norm.String(),
			protocol.MethodUpdatePortForward,
			protocol.UpdatePortForwardParams{ID: f.editID, HostPort: norm.HostPort, GuestAddress: norm.GuestAddress, GuestPort: norm.GuestPort}, false)
	}
	return m.launchMutation("net", "addPortForward", "add port forward "+norm.String(),
		protocol.MethodAddPortForward,
		protocol.AddPortForwardParams{HostPort: norm.HostPort, GuestAddress: norm.GuestAddress, GuestPort: norm.GuestPort}, false)
}

func (m *policyModel) handlePortForwardKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	forwardsLen := 0
	if m.hasSnapshot {
		forwardsLen = len(m.snapshot.Policy.PortForwards)
	}
	switch key {
	case "up", "k":
		m.forwardSel = clampIndex(m.forwardSel-1, forwardsLen)
		return nil
	case "down", "j":
		m.forwardSel = clampIndex(m.forwardSel+1, forwardsLen)
		return nil
	case "a":
		return m.openPortForwardForm()
	case "enter":
		return m.openEditPortForwardForm()
	case "d":
		return m.confirmRemovePortForward()
	}
	return nil
}

func (m *policyModel) confirmRemovePortForward() tea.Cmd {
	if m.busy["net"] {
		m.statusMsg = "network request in progress; remove disabled"
		return nil
	}
	if !m.hasSnapshot {
		m.actionErr = "cannot remove port forward: snapshot not loaded"
		m.statusMsg = "remove blocked"
		return nil
	}
	forwards := m.snapshot.Policy.PortForwards
	if len(forwards) == 0 {
		m.statusMsg = "no port forward selected"
		return nil
	}
	m.forwardSel = clampIndex(m.forwardSel, len(forwards))
	forward := forwards[m.forwardSel]
	c := newConfirm(confirmPortForwardRemove, "Remove local port forward",
		fmt.Sprintf("Remove %s?", forward.String()),
		"The host listener and its active connections will close immediately.",
		"Other network rules and forwards stay active.")
	c.id = forward.ID
	c.desc = forward.String()
	m.confirm = c
	return nil
}

func (m *policyModel) portForwardBody(width, capacity int) []string {
	if !m.hasSnapshot {
		return []string{styleInfo.Render("Waiting for policy snapshot ...")}
	}
	forwards := m.snapshot.Policy.PortForwards
	lines := []string{
		styleHint.Render("Host 127.0.0.1 -> guest TCP; Left/Right switches sections."),
	}
	if len(forwards) == 0 {
		return append(lines, styleHint.Render("No local port forwards. Press a to add one."))
	}
	m.forwardSel = clampIndex(m.forwardSel, len(forwards))
	header := "  " + padRight("FORWARD", 40) + " " + padRight("STATE", 10) + " " + "DETAIL"
	rowsCap := capacity - len(lines) - 1
	if rowsCap < 1 {
		rowsCap = 1
	}
	start, end := window(len(forwards), m.forwardSel, rowsCap)
	header += fmt.Sprintf("  [%d-%d of %d]", start+1, end, len(forwards))
	lines = append(lines, styleColumnHeader.Render(padANSI(truncateLine(header, width), width)))
	for i := start; i < end; i++ {
		forward := forwards[i]
		state := "pending"
		detail := "saved (VM stopped)"
		if item := itemFor(m.snapshot.Items, "port_forward", forward.ID, ""); item != nil {
			if item.State != "" {
				state = item.State
			}
			if item.Actual != "" {
				detail = item.Actual
			}
			if item.Error != "" {
				detail = item.Error
			}
		}
		marker := " "
		if i == m.forwardSel {
			marker = iconChevron
		}
		line := fmt.Sprintf("%s %s %s %s", marker, padRight(forward.String(), 40), padRight(state, 10), detail)
		line = truncateLine(line, width)
		if i == m.forwardSel {
			line = highlightRow(line, width)
		}
		lines = append(lines, line)
	}
	return lines
}
