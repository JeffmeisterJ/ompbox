package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
	"ompbox/internal/setup"
	"ompbox/internal/store"
)

func TestManifestExportScreenExportsPresetAndProfile(t *testing.T) {
	root := t.TempDir()
	if _, err := store.SaveOMPProfile(root, store.OMPProfile{
		Name: "ghidra", Config: "model: qwen\n", ModelsConfig: "providers: {}\n",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveCustomPreset(root, policy.Preset{
		Name: "ghidra", Description: "Ghidra policy",
		Policy: policy.Policy{Network: []policy.NetworkRule{
			{Action: policy.NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{443}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	m := newManagerModel(root, t.TempDir())
	m.width, m.height = 80, 24
	m.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}}}
	managerView := stripANSI(m.View())
	if !strings.Contains(managerView, "[x Manifest]") {
		t.Fatalf("manager action bar missing [x Manifest]:\n%s", managerView)
	}
	m.handleKey(keyRune('x'))
	if m.manifests == nil {
		t.Fatal("x did not open manifest export screen")
	}
	view := stripANSI(m.manifests.view())
	for _, want := range []string{"Export sandbox manifest", "ghidra", "OMP profiles", "Custom presets"} {
		if !strings.Contains(view, want) {
			t.Fatalf("manifest view missing %q:\n%s", want, view)
		}
	}
	// Focus walks profiles -> presets -> path; Enter exports from the path field.
	exportDir := t.TempDir()
	exportPath := filepath.Join(exportDir, "ghidra-sandbox.yaml")
	m.manifests.path.SetValue(exportPath)
	m.manifests.focus = 2
	m.manifests.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.manifests.actionErr != "" {
		t.Fatalf("export error: %q", m.manifests.actionErr)
	}
	if !strings.Contains(m.manifests.statusMsg, "exported manifest") {
		t.Fatalf("export status = %q", m.manifests.statusMsg)
	}
	b, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := setup.Parse(exportPath)
	if err != nil {
		t.Fatalf("reparse exported manifest: %v\n%s", err, string(b))
	}
	if got.OMP.Name != "ghidra" || got.Policy.Name != "ghidra" {
		t.Fatalf("manifest = %+v", got)
	}
	if !strings.Contains(got.OMP.Config, "qwen") || !strings.Contains(got.OMP.Models, "providers") {
		t.Fatalf("manifest omp = %+v", got.OMP)
	}
	if len(got.Policy.Network) != 1 || got.Policy.Network[0].CIDR != "0.0.0.0/0" {
		t.Fatalf("manifest policy = %+v", got.Policy)
	}

	// After export the focus stays on the path field; Esc returns to the lists,
	// then Esc from the lists exits to the manager.
	m.manifests.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	if m.manifests.focus != 0 {
		t.Fatalf("Esc from path field did not return to lists: focus=%d", m.manifests.focus)
	}
	m.manifests.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.manifests.exitToManager {
		t.Fatal("Esc from lists did not exit manifest screen")
	}
}

func TestManifestExportBlocksMissingSelection(t *testing.T) {
	root := t.TempDir()
	m := newManifestExportModel(root)
	m.width, m.height = 80, 24
	m.focus = 2
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.actionErr == "" {
		t.Fatal("empty data root did not block export")
	}
}

func TestManifestExportHelpAndRefresh(t *testing.T) {
	root := t.TempDir()
	m := newManifestExportModel(root)
	m.width, m.height = 80, 24
	m.handleKey(keyRune('?'))
	if !m.help {
		t.Fatal("? did not open help")
	}
	view := stripANSI(m.view())
	if !strings.Contains(view, "Keyboard help") {
		t.Fatalf("help view missing:\n%s", view)
	}
	m.handleKey(keyRune('?'))
	if m.help {
		t.Fatal("? did not close help")
	}
	m.handleKey(keyRune('r'))
	if !strings.Contains(m.statusMsg, "refreshed") {
		t.Fatalf("refresh status = %q", m.statusMsg)
	}
}
