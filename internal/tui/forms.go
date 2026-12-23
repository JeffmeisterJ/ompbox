package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"omp-sandbox/internal/paths"
	"omp-sandbox/internal/policy"
)

func newInput(width, limit int) textinput.Model {
	ti := textinput.New()
	ti.Prompt = ""
	ti.Width = width
	ti.CharLimit = limit
	return ti
}

// ---------------------------------------------------------------------------
// New instance form

type newInstanceForm struct {
	name, memory, vcpus, disk textinput.Model
	focus                     int
	submitting                bool
	err                       string
}

func newNewInstanceForm(width int) (*newInstanceForm, tea.Cmd) {
	inputWidth := width - 16
	if inputWidth < 12 {
		inputWidth = 12
	}
	f := &newInstanceForm{
		name:   newInput(inputWidth, 32),
		memory: newInput(inputWidth, 8),
		vcpus:  newInput(inputWidth, 3),
		disk:   newInput(inputWidth, 5),
	}
	f.name.Placeholder = "sandbox"
	f.memory.SetValue("4096")
	f.vcpus.SetValue("2")
	f.disk.SetValue("20")
	return f, f.name.Focus()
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
	f.inputAt(f.focus).Blur()
	f.focus = (f.focus + delta + 4) % 4
	return f.inputAt(f.focus).Focus()
}

func (f *newInstanceForm) updateFocused(msg tea.Msg) tea.Cmd {
	if f.submitting {
		return nil
	}
	inp := f.inputAt(f.focus)
	var cmd tea.Cmd
	*inp, cmd = inp.Update(msg)
	return cmd
}

func (f *newInstanceForm) render(width int, dataRoot string) []string {
	field := func(i int, label string) string {
		marker := " "
		if f.focus == i {
			marker = ">"
		}
		return fmt.Sprintf("%s %s %s", marker, padRight(label, 10), f.inputAt(i).View())
	}
	lines := []string{styleTitle.Render("New instance"), ""}
	lines = append(lines,
		field(0, "Name"),
		field(1, "Memory MiB"),
		field(2, "vCPUs"),
		field(3, "Disk GiB"),
		"",
		"Name must match [a-z0-9][a-z0-9_-]{0,31}; default is the next free sandbox name.",
		"Defaults: 4096 MiB RAM, 2 vCPUs, 20 GiB disk.",
		"Guest image: "+paths.GuestImage(dataRoot),
	)
	if f.submitting {
		lines = append(lines, "", "Creating instance ...")
	}
	if f.err != "" {
		lines = append(lines, "")
		for _, line := range wrapText("! "+f.err, width) {
			lines = append(lines, line)
		}
	}
	return wrapPlainLines(lines, width)
}

// ---------------------------------------------------------------------------
// Add filesystem share form

type shareForm struct {
	source     textinput.Model
	name       textinput.Model
	mode       policy.Mode
	focus      int // 0 source, 1 name, 2 mode
	nameEdited bool
	hint       string
	err        string
}

func newShareForm(width int) (*shareForm, tea.Cmd) {
	inputWidth := width - 18
	if inputWidth < 16 {
		inputWidth = 16
	}
	f := &shareForm{
		source: newInput(inputWidth, 1024),
		name:   newInput(inputWidth, 32),
		mode:   policy.RO,
	}
	f.source.Placeholder = "/absolute/host/directory"
	f.name.Placeholder = "generated from folder name"
	return f, f.source.Focus()
}

func (f *shareForm) setWidth(width int) {
	w := width - 18
	if w < 16 {
		w = 16
	}
	f.source.Width = w
	f.name.Width = w
}

func (f *shareForm) inputAt(i int) *textinput.Model {
	if i == 0 {
		return &f.source
	}
	return &f.name
}

func (f *shareForm) moveFocus(delta int) tea.Cmd {
	if f.focus != 2 {
		f.inputAt(f.focus).Blur()
	}
	f.focus = (f.focus + delta + 3) % 3
	if f.focus != 2 {
		return f.inputAt(f.focus).Focus()
	}
	return nil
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

func isExistingDir(path string) bool {
	p := strings.TrimSpace(path)
	if p == "" || !strings.HasPrefix(p, "/") {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// completeDirectoryPath implements host-directory completion. It returns the
// completed input (unchanged when there is no unambiguous extension) and a
// short human-readable hint.
func completeDirectoryPath(input string) (string, string) {
	in := strings.TrimSpace(input)
	if in == "" {
		return input, "enter an absolute directory path"
	}
	if !strings.HasPrefix(in, "/") {
		return input, "path must be absolute"
	}
	dir, base := filepath.Split(in)
	if dir == "" {
		dir = "/"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return input, "cannot list " + dir
	}
	var names []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), base) {
			continue
		}
		full := filepath.Join(dir, e.Name())
		fi, err := os.Stat(full)
		if err == nil && fi.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return input, "no matching directories"
	}
	if len(names) == 1 {
		full := filepath.Join(dir, names[0]) + "/"
		return full, "completed " + names[0]
	}
	common := names[0]
	for _, n := range names[1:] {
		for !strings.HasPrefix(n, common) && common != "" {
			common = common[:len(common)-1]
		}
	}
	if len(common) > len(base) {
		return filepath.Join(dir, common), fmt.Sprintf("%d matches: %s", len(names), strings.Join(names, ", "))
	}
	return input, "matches: " + strings.Join(names, ", ")
}

func (f *shareForm) render(width int) []string {
	field := func(i int, label string) string {
		marker := " "
		if f.focus == i {
			marker = ">"
		}
		return fmt.Sprintf("%s %s %s", marker, padRight(label, 10), f.inputAt(i).View())
	}
	modeLine := fmt.Sprintf("  %s %s   (Ctrl+T toggles)", padRight("Mode", 10), f.mode)
	if f.focus == 2 {
		modeLine = fmt.Sprintf("> %s %s   (space/Left/Right/Ctrl+T toggles)", padRight("Mode", 10), f.mode)
	}
	lines := []string{
		styleTitle.Render("Add filesystem share"),
		"",
		field(0, "Source"),
		field(1, "Name"),
		modeLine,
		"",
		"Host absolute directory only. Guest path is /mnt/omp/<name>.",
		"Tab in Source completes directories; Tab/Shift+Tab (or Up/Down) moves fields.",
		"Defaults: read-only, with the name generated from the source directory.",
	}
	if f.hint != "" {
		lines = append(lines, "completion: "+truncateLine(f.hint, width-12))
	}
	if f.err != "" {
		lines = append(lines, "")
		lines = append(lines, wrapText("! "+f.err, width)...)
	}
	return wrapPlainLines(lines, width)
}

// ---------------------------------------------------------------------------
// Add network rule form

type networkForm struct {
	isCIDR bool
	target textinput.Model
	ports  textinput.Model
	focus  int // 0 kind, 1 target, 2 ports
	err    string
}

func newNetworkForm(width int) (*networkForm, tea.Cmd) {
	inputWidth := width - 18
	if inputWidth < 16 {
		inputWidth = 16
	}
	f := &networkForm{
		target: newInput(inputWidth, 512),
		ports:  newInput(inputWidth, 512),
		focus:  1,
	}
	f.target.Placeholder = "example.com or *.example.com"
	f.ports.SetValue("443")
	f.syncPlaceholder()
	return f, f.target.Focus()
}

func (f *networkForm) syncPlaceholder() {
	if f.isCIDR {
		f.target.Placeholder = "203.0.113.0/24 or 127.0.0.1/32"
	} else {
		f.target.Placeholder = "example.com or *.example.com"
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
	if i == 1 {
		return &f.target
	}
	return &f.ports
}

func (f *networkForm) moveFocus(delta int) tea.Cmd {
	if f.focus != 0 {
		f.inputAt(f.focus).Blur()
	}
	f.focus = (f.focus + delta + 3) % 3
	if f.focus != 0 {
		return f.inputAt(f.focus).Focus()
	}
	return nil
}

func (f *networkForm) render(width int) []string {
	kind := "Hostname"
	examples := "Host examples: example.com (exact)   *.example.com (subdomains only)"
	if f.isCIDR {
		kind = "CIDR"
		examples = "CIDR examples: 203.0.113.0/24   loopback 127.0.0.1/32   private 10.0.0.0/8"
	}
	field := func(i int, label, value string) string {
		marker := " "
		if f.focus == i {
			marker = ">"
		}
		return fmt.Sprintf("%s %s %s", marker, padRight(label, 10), value)
	}
	kindLine := field(0, "Kind", kind+"   (Ctrl+T toggles Hostname/CIDR)")
	var targetLine, portsLine string
	if f.focus == 0 {
		targetLine = "  " + padRight("Target", 10) + " " + f.target.View()
		portsLine = "  " + padRight("Ports", 10) + " " + f.ports.View()
	} else {
		targetLine = field(1, "Target", f.target.View())
		portsLine = field(2, "Ports", f.ports.View())
	}
	lines := []string{
		styleTitle.Render("Add network allow rule"),
		"",
		kindLine,
		targetLine,
		portsLine,
		"",
		examples,
		"Ports: comma- or space-separated 1-65535 (e.g. 443 or 80,443).",
		"Tab/Shift+Tab (or Up/Down) moves fields.",
		"Default port is 443.",
	}
	if f.err != "" {
		lines = append(lines, "")
		lines = append(lines, wrapText("! "+f.err, width)...)
	}
	return wrapPlainLines(lines, width)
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
