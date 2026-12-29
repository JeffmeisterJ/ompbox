package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/protocol"
)

func TestCompactActionButtonsKeepEssentialCommands(t *testing.T) {
	actions := []actionButton{
		{Key: "Up/Down", Label: "Select", Enabled: true},
		{Key: "a", Label: "Add", Enabled: true},
		{Key: "r", Label: "Refresh", Enabled: true},
		{Key: "?", Label: "Help", Enabled: true},
		{Key: "q", Label: "Quit", Enabled: true},
	}
	compact := compactActionButtons(actions, 40)
	if len(compact) > 5 {
		t.Fatalf("compact action count = %d, want <= 5", len(compact))
	}
	view := stripANSI(strings.Join(renderActionButtons(40, actions), "\n"))
	for _, want := range []string{"[Up/Down Select]", "[a Add]", "[? Help]", "[q Quit]"} {
		if !strings.Contains(view, want) {
			t.Fatalf("compact action bar missing %q:\n%s", want, view)
		}
	}
}

func TestResponsiveTabBarUsesShortLabelsAtNarrowWidth(t *testing.T) {
	m := newTestPolicyModel(ptrSnapshot(testSnapshot()))
	m.width, m.height = 40, 12
	view := stripANSI(strings.Join(m.tabBar(), "\n"))
	if strings.Contains(view, "Filesystem") {
		t.Fatalf("narrow tab bar unexpectedly uses full label:\n%s", view)
	}
	for _, want := range []string{"1", "2", "3", "4", "5"} {
		if !strings.Contains(view, want) {
			t.Fatalf("narrow tab bar missing numeric destination %q:\n%s", want, view)
		}
	}
}

func TestStatusSummaryAndDetails(t *testing.T) {
	snap := testSnapshot()
	snap.InstanceDir = "/tmp/instance"
	snap.Events = []protocol.Event{{Message: "reconciled policy"}}
	m := newTestPolicyModel(ptrSnapshot(snap))
	m.tab = 3
	summary := stripANSI(strings.Join(m.statusLines(80), "\n"))
	if !strings.Contains(summary, "Status summary") || strings.Contains(summary, "Item status:") {
		t.Fatalf("status summary contains unexpected details:\n%s", summary)
	}
	m.handleKey(keyRune('d'))
	if !m.statusDetails {
		t.Fatal("d did not enable Status details")
	}
	details := stripANSI(strings.Join(m.statusLines(80), "\n"))
	for _, want := range []string{"Paths and sockets:", "Item status:", "Supervisor events", "reconciled policy"} {
		if !strings.Contains(details, want) {
			t.Fatalf("Status details missing %q:\n%s", want, details)
		}
	}
}

func TestManifestPathFocusDoesNotMoveProfileSelection(t *testing.T) {
	root := t.TempDir()
	m := newManifestExportModel(root)
	m.profiles = nil
	m.presets = nil
	m.focus = 2
	m.profileSel = 0
	m.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	if m.profileSel != 0 {
		t.Fatalf("Down in path field changed profile selection to %d", m.profileSel)
	}
}

func TestGlyphFallbackAndBusyStatus(t *testing.T) {
	t.Setenv("OMPBOX_TUI_ASCII", "1")
	if got := glyph("\uf0ac", "[NET]"); got != "[NET]" {
		t.Fatalf("ASCII glyph = %q", got)
	}
	if got := busyStatusLine(map[string]bool{"net": true, "fs": true}); !strings.Contains(got, "filesystem, network") {
		t.Fatalf("busy status = %q", got)
	}
}

func TestCompactFormsPreserveValidationErrors(t *testing.T) {
	form, _ := newNetworkForm(80)
	form.err = "invalid target"
	lines := form.render(40, 6)
	view := stripANSI(strings.Join(lines, "\n"))
	if !strings.Contains(view, "invalid target") {
		t.Fatalf("compact form lost validation error:\n%s", view)
	}
	if len(lines) > 8 {
		t.Fatalf("compact form has %d lines, want bounded output", len(lines))
	}
}
