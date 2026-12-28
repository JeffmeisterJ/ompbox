package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"ompbox/internal/protocol"
	"ompbox/internal/store"
)

func TestManagerSavesOMPConfigFromRunningSandbox(t *testing.T) {
	root := t.TempDir()
	m := newManagerModel(root, t.TempDir())
	m.width, m.height = 80, 24
	m.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}, state: protocol.StateRunning}}

	m.handleKey(keyRune('c'))
	if !m.busy["demo"] {
		t.Fatal("c did not request the sandbox OMP config")
	}
	m.handleManagerResult(managerResultMsg{
		name: "demo", tag: "readOMPConfig", label: "read OMP config demo",
		resp: protocol.Response{OK: true, OMPConfig: "model: test\nprovider: custom\n", OMPModels: "providers:\n  custom: {}\n"},
	})
	if m.profileForm == nil {
		t.Fatal("reading OMP config did not open the profile form")
	}
	view := stripANSI(m.View())
	for _, want := range []string{"Save sandbox OMP config as profile", "[Enter Save Profile]"} {
		if !strings.Contains(view, want) {
			t.Fatalf("profile form missing %q:\n%s", want, view)
		}
	}
	m.profileForm.name.SetValue("Work_Config")
	m.profileForm.description.SetValue("servers and settings")
	m.handleOMPProfileFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.profileForm != nil {
		t.Fatalf("profile form stayed open: %#v", m.profileForm)
	}
	if m.actionErr != "" || !strings.Contains(m.statusMsg, "OMP profile saved: work_config") {
		t.Fatalf("save result actionErr=%q status=%q", m.actionErr, m.statusMsg)
	}
	p, err := store.GetOMPProfile(root, "work_config")
	if err != nil {
		t.Fatal(err)
	}
	if p.Config != "model: test\nprovider: custom\n" || p.ModelsConfig != "providers:\n  custom: {}\n" || p.SourceInstance != "demo" || p.Description != "servers and settings" {
		t.Fatalf("saved OMP profile = %+v", p)
	}
}

func TestNewInstanceFormSelectsOMPProfile(t *testing.T) {
	root := t.TempDir()
	if _, err := store.SaveOMPProfile(root, store.OMPProfile{Name: "alpha", Config: "a: 1\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveOMPProfile(root, store.OMPProfile{Name: "beta", Description: "Beta config", Config: "b: 2\n"}); err != nil {
		t.Fatal(err)
	}
	m := newManagerModel(root, t.TempDir())
	m.width, m.height = 80, 24
	m.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}, state: protocol.StateStopped}}
	m.handleKey(keyRune('n'))
	if m.form == nil {
		t.Fatal("n did not open new instance form")
	}
	if len(m.form.ompProfiles) != 2 {
		t.Fatalf("form OMP profiles = %+v", m.form.ompProfiles)
	}
	if p, ok := m.form.selectedOMPProfile(); ok {
		t.Fatalf("default OMP profile = %+v, want image default", p)
	}
	view := stripANSI(m.View())
	if !strings.Contains(view, "OMP Config") || !strings.Contains(view, "(image default)") {
		t.Fatalf("new form missing OMP config selector:\n%s", view)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyShiftTab})
	if m.form.focus != 5 {
		t.Fatalf("Shift+Tab from Name focus = %d, want 5 (OMP Config)", m.form.focus)
	}
	if !strings.Contains(stripANSI(m.View()), "[Left/Right Profile]") {
		t.Fatalf("OMP Config focus does not enable profile button:\n%s", stripANSI(m.View()))
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyRight})
	p, ok := m.form.selectedOMPProfile()
	if !ok || p.Name != "alpha" {
		t.Fatalf("first cycle OMP profile = %+v ok=%v, want alpha", p, ok)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyRight})
	p, ok = m.form.selectedOMPProfile()
	if !ok || p.Name != "beta" {
		t.Fatalf("second cycle OMP profile = %+v ok=%v, want beta", p, ok)
	}
	if !strings.Contains(stripANSI(m.View()), "Beta config") {
		t.Fatalf("selected OMP profile description not visible:\n%s", stripANSI(m.View()))
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyLeft})
	if p, _ := m.form.selectedOMPProfile(); p.Name != "alpha" {
		t.Fatalf("Left selected %q, want alpha", p.Name)
	}
}

func TestOMPProfilesScreenExportsAndDeletes(t *testing.T) {
	root := t.TempDir()
	if _, err := store.SaveOMPProfile(root, store.OMPProfile{
		Name: "work", Description: "Work servers", Config: "model: work\n",
		ModelsConfig: "providers:\n  work: {}\n", SourceInstance: "demo",
	}); err != nil {
		t.Fatal(err)
	}
	m := newManagerModel(root, t.TempDir())
	m.width, m.height = 80, 24
	m.rows = []managerRow{{spec: protocol.InstanceSpec{Name: "demo"}}}
	m.handleKey(keyRune('p'))
	if m.profiles == nil {
		t.Fatal("p did not open OMP profiles screen")
	}
	view := stripANSI(m.profiles.view())
	for _, want := range []string{"OMP profiles", "work", "demo", "[e Export]", "[d Delete]"} {
		if !strings.Contains(view, want) {
			t.Fatalf("OMP profiles view missing %q:\n%s", want, view)
		}
	}

	m.profiles.handleKey(keyRune('e'))
	if m.profiles.exportForm == nil {
		t.Fatal("e did not open export form")
	}
	if !m.profiles.exportForm.hasModels {
		t.Fatal("export form did not expose models path for profile with models config")
	}
	exportDir := t.TempDir()
	exportPath := filepath.Join(exportDir, "nested", "work.yml")
	modelsPath := filepath.Join(exportDir, "nested", "work-models.yml")
	m.profiles.exportForm.path.SetValue(exportPath)
	m.profiles.exportForm.modelsPath.SetValue(modelsPath)
	m.profiles.handleExportFormKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.profiles.exportForm != nil {
		t.Fatalf("export form stayed open: %#v", m.profiles.exportForm)
	}
	b, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "model: work\n" {
		t.Fatalf("exported profile = %q", string(b))
	}
	mb, err := os.ReadFile(modelsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(mb) != "providers:\n  work: {}\n" {
		t.Fatalf("exported profile models = %q", string(mb))
	}
	if !strings.Contains(m.profiles.statusMsg, "exported OMP profile work") {
		t.Fatalf("export status = %q", m.profiles.statusMsg)
	}

	m.profiles.handleKey(keyRune('d'))
	if m.profiles.confirm == nil || m.profiles.confirm.kind != confirmOMPProfileDelete || m.profiles.confirm.yes {
		t.Fatalf("delete confirmation = %#v", m.profiles.confirm)
	}
	m.profiles.handleConfirmKey(keyRune('y'))
	if m.profiles.confirm != nil || len(m.profiles.profiles) != 0 {
		t.Fatalf("after delete confirm=%#v profiles=%+v", m.profiles.confirm, m.profiles.profiles)
	}
	if _, err := store.GetOMPProfile(root, "work"); err == nil {
		t.Fatal("deleted OMP profile still exists")
	}

	m.profiles.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	if !m.profiles.exitToManager {
		t.Fatal("Esc did not exit OMP profiles screen")
	}
}
