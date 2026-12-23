package tui

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"omp-sandbox/internal/policy"
	"omp-sandbox/internal/protocol"
)

var styleTitle = lipgloss.NewStyle().Bold(true)

type confirmKind int

const (
	confirmShareMode confirmKind = iota + 1
	confirmShareRemove
	confirmNetworkRemove
	confirmUSBAdd
	confirmVMStop
	confirmDestroy
)

// confirmState is an explicit, fail-safe confirmation. Every confirmation
// starts with "No" selected so that a stray Enter never performs a dangerous
// action.
type confirmState struct {
	kind       confirmKind
	title      string
	lines      []string
	yes        bool
	name       string
	source     string
	targetMode policy.Mode
	id         string
	desc       string
	selector   protocol.USBSelector
}

func newConfirm(kind confirmKind, title string, lines ...string) *confirmState {
	return &confirmState{kind: kind, title: title, lines: lines, yes: false}
}

func (c *confirmState) render(width int) []string {
	out := []string{styleTitle.Render(c.title), ""}
	for _, line := range c.lines {
		out = append(out, wrapText(line, width)...)
	}
	out = append(out, "")
	if c.yes {
		out = append(out, "  No   > Yes    [Enter confirms; n/Esc cancels]")
	} else {
		out = append(out, "> No     Yes    [Enter cancels; choose Yes or press y to confirm]")
	}
	return out
}

type attachDoneMsg struct {
	err error
}

// attachExecCmd suspends the Bubble Tea program, runs the attach client in the
// user's terminal, and resumes the TUI when it returns.
func attachExecCmd(name string) tea.Cmd {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		exe = "omp-sandbox"
	}
	cmd := exec.Command(exe, "attach", name)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return tea.ExecProcess(cmd, func(err error) tea.Msg {
		return attachDoneMsg{err: err}
	})
}

func defaultSize(width, height int) (int, int) {
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 24
	}
	return width, height
}

func stripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\x1b' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) {
				c := s[i]
				if c >= 0x40 && c <= 0x7e {
					break
				}
				i++
			}
		}
	}
	return b.String()
}

func truncateLine(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= width {
		return s
	}
	rs := []rune(stripANSI(s))
	if len(rs) <= width {
		return string(rs)
	}
	if width <= 3 {
		return string(rs[:width])
	}
	return string(rs[:width-3]) + "..."
}

func padRight(s string, width int) string {
	if width <= 0 {
		return ""
	}
	rs := []rune(stripANSI(s))
	if len(rs) >= width {
		return truncateLine(s, width)
	}
	return s + strings.Repeat(" ", width-len(rs))
}

func sanitize(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}

func wrapText(s string, width int) []string {
	if width <= 0 {
		width = 80
	}
	var out []string
	for _, raw := range strings.Split(s, "\n") {
		raw = strings.ReplaceAll(raw, "\r", "")
		if raw == "" {
			out = append(out, "")
			continue
		}
		rs := []rune(raw)
		for len(rs) > width {
			out = append(out, string(rs[:width]))
			rs = rs[width:]
		}
		out = append(out, string(rs))
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out
}

func clipLines(lines []string, width, height int) string {
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 24
	}
	if len(lines) > height {
		lines = lines[:height]
	}
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = truncateLine(line, width)
	}
	return strings.Join(out, "\n")
}

// composeScreen keeps the status/error/footer rows visible while fitting the
// body into the remaining terminal height.
func composeScreen(width, height int, top, body, bottom []string) string {
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 24
	}
	if len(top) > height {
		top = top[:height]
		body = nil
		bottom = nil
	}
	remaining := height - len(top) - len(bottom)
	if remaining < 0 {
		// Preserve top and as much of the bottom (errors/footer) as possible.
		maxBottom := height - len(top)
		if maxBottom < 1 {
			maxBottom = 1
		}
		if len(bottom) > maxBottom {
			bottom = bottom[:maxBottom]
		}
		remaining = height - len(top) - len(bottom)
		if remaining < 0 {
			remaining = 0
		}
	}
	if len(body) > remaining {
		body = body[:remaining]
	}
	lines := make([]string, 0, len(top)+len(body)+len(bottom))
	lines = append(lines, top...)
	lines = append(lines, body...)
	lines = append(lines, bottom...)
	return clipLines(lines, width, height)
}

// window returns the [start,end) slice of a list that keeps selected visible.
func window(total, selected, capacity int) (int, int) {
	if total <= 0 || capacity <= 0 {
		return 0, 0
	}
	if capacity >= total {
		return 0, total
	}
	if selected < 0 {
		selected = 0
	}
	if selected >= total {
		selected = total - 1
	}
	start := 0
	if selected >= capacity {
		start = selected - capacity + 1
	}
	if start+capacity > total {
		start = total - capacity
	}
	if start < 0 {
		start = 0
	}
	return start, start + capacity
}

func clampIndex(i, n int) int {
	if n <= 0 {
		return 0
	}
	if i < 0 {
		return 0
	}
	if i >= n {
		return n - 1
	}
	return i
}

func formatPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprint(p)
	}
	return strings.Join(parts, ",")
}

func formatUptime(seconds int64) string {
	if seconds < 0 {
		seconds = 0
	}
	h := seconds / 3600
	m := (seconds % 3600) / 60
	s := seconds % 60
	if h > 0 {
		return fmt.Sprintf("%dh%02dm%02ds", h, m, s)
	}
	if m > 0 {
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func snapshotErrorCount(snap protocol.Snapshot) int {
	n := 0
	for _, item := range snap.Items {
		if strings.TrimSpace(item.Error) != "" {
			n++
		}
	}
	if strings.TrimSpace(snap.Error) != "" {
		n++
	}
	return n
}

func responseError(resp protocol.Response, err error) string {
	if err != nil {
		return err.Error()
	}
	if !resp.OK {
		if strings.TrimSpace(resp.Error) != "" {
			return resp.Error
		}
		return "request failed"
	}
	return ""
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func statusLine(prefix, text string, width int) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	lines := wrapText(prefix+text, width)
	return lines
}

func batchCmds(cmds []tea.Cmd) tea.Cmd {
	var active []tea.Cmd
	for _, cmd := range cmds {
		if cmd != nil {
			active = append(active, cmd)
		}
	}
	switch len(active) {
	case 0:
		return nil
	case 1:
		return active[0]
	default:
		return tea.Batch(active...)
	}
}

func shortTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("15:04:05")
}

func itemFor(items []protocol.ItemStatus, kind, id, name string) *protocol.ItemStatus {
	for i := range items {
		it := &items[i]
		if it.Kind != "" && it.Kind != kind {
			continue
		}
		if id != "" && it.ID == id {
			return it
		}
		if name != "" && it.Name == name {
			return it
		}
	}
	return nil
}
