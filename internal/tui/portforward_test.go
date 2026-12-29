package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
)

func TestPortForwardSectionsValidationAndActions(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	m.tab = 1
	view := stripANSI(m.View())
	for _, want := range []string{"Firewall", "Local port forwards", "example.com"} {
		if !strings.Contains(view, want) {
			t.Fatalf("Network sections missing %q:\n%s", want, view)
		}
	}
	m.handleKey(keyRune('l'))
	if m.networkSection != 0 {
		t.Fatalf("l unexpectedly changed sections: section=%d", m.networkSection)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyRight})
	if m.networkSection != 1 {
		t.Fatalf("Right did not open local port forwards: section=%d", m.networkSection)
	}
	view = stripANSI(m.View())
	for _, want := range []string{"Local port forwards", "No local port forwards", "[Left/Right Section]", "[a Add]"} {
		if !strings.Contains(view, want) {
			t.Fatalf("forward view missing %q:\n%s", want, view)
		}
	}

	m.handleKey(keyRune('a'))
	if m.forwardForm == nil {
		t.Fatal("a did not open port-forward form")
	}
	m.forwardForm.hostPort.SetValue("not-a-port")
	m.forwardForm.guestPort.SetValue("8000")
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.forwardForm == nil || m.forwardForm.err == "" || m.busy["net"] {
		t.Fatalf("invalid host port was not rejected inline: %#v", m.forwardForm)
	}
	m.forwardForm.hostPort.SetValue("18080")
	m.forwardForm.guestPort.SetValue("not-a-port")
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.forwardForm == nil || !strings.Contains(m.forwardForm.err, "guest port") {
		t.Fatalf("invalid guest port was not rejected inline: %#v", m.forwardForm)
	}
	m.forwardForm.guestPort.SetValue("8000")
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.forwardForm != nil || !m.busy["net"] {
		t.Fatalf("valid forward did not launch mutation: form=%#v busy=%v", m.forwardForm, m.busy["net"])
	}
	m.busy = make(map[string]bool)

	snap := testSnapshot()
	forward, err := policy.NormalizePortForward(policy.PortForward{HostPort: 18080, GuestPort: 8000})
	if err != nil {
		t.Fatal(err)
	}
	snap.Policy.PortForwards = []policy.PortForward{forward}
	snap.Items = append(snap.Items, protocolItemForForward(forward))
	m.applySnapshot(snap)
	m.networkSection = 1
	view = stripANSI(m.View())
	if !strings.Contains(view, "127.0.0.1:18080 -> 127.0.0.1:8000") {
		t.Fatalf("forward row missing mapping:\n%s", view)
	}

	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.forwardForm == nil || m.forwardForm.editID != forward.ID || m.forwardForm.hostPort.Value() != "18080" {
		t.Fatalf("Enter did not prefill edit form: %#v", m.forwardForm)
	}
	m.forwardForm.guestPort.SetValue("8001")
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.forwardForm != nil || !m.busy["net"] {
		t.Fatalf("edit did not launch update: form=%#v busy=%v", m.forwardForm, m.busy["net"])
	}
	m.busy = make(map[string]bool)

	m.handleKey(keyRune('d'))
	if m.confirm == nil || m.confirm.kind != confirmPortForwardRemove || m.confirm.yes {
		t.Fatalf("remove confirmation = %#v", m.confirm)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.confirm != nil || m.busy["net"] {
		t.Fatal("Enter on default No removed the forward")
	}
	m.handleKey(keyRune('d'))
	m.handleKey(keyRune('y'))
	if m.confirm != nil || !m.busy["net"] {
		t.Fatal("confirmed removal did not launch mutation")
	}

	m.busy = make(map[string]bool)
	m.networkSection = 1
	m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.exitToManager {
		t.Fatal("Esc did not back out to manager from Local port forwards")
	}
	m.exitToManager = false
	m.handleKey(keyRune('1'))
	m.handleKey(keyRune('2'))
	if m.networkSection != 0 {
		t.Fatal("entering Network tab did not reset to Firewall")
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyRight})
	m.handleKey(keyRune('2'))
	if m.networkSection != 1 {
		t.Fatalf("selecting current Network tab reset section: section=%d", m.networkSection)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.exitToManager {
		t.Fatal("Esc did not back out to manager from Local port forwards")
	}
	m.exitToManager = false
	m.handleKey(keyRune('1'))
	m.handleKey(keyRune('2'))
	m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.exitToManager {
		t.Fatal("Esc did not back out to manager from Firewall")
	}
}

func protocolItemForForward(forward policy.PortForward) protocol.ItemStatus {
	return protocol.ItemStatus{Kind: "port_forward", ID: forward.ID, State: "active", Actual: "listening"}
}
