package tui

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
)

// Soft Vaporwave palette: muted lavender and dusty rose over dark indigo, with
// restrained cyan accents. Values are converted to the terminal's negotiated
// color profile (truecolor, 256, or 16 colors).
const (
	colorBase     = "#101018"
	colorSurface  = "#1d1b2e"
	colorSurface2 = "#302943"
	colorOverlay  = "#716b80"
	colorSubtext  = "#aaa4ba"
	colorText     = "#e8e4f0"
	colorMauve    = "#b9a7e6"
	colorPink     = "#e6a6c9"
	colorSky      = "#8bd3dd"
	colorTeal     = "#9ed6b3"
	colorGreen    = "#a8cfae"
	colorYellow   = "#e8d59a"
	colorPeach    = "#d8a7b1"
	colorRed      = "#e58a9b"
	colorLavender = "#b9a7e6"
	colorBorder   = "#6f8f9d"
)

const (
	// Nerd Font glyphs (Font Awesome range): decorative single-cell icons whose
	// foreground colors carry the vaporwave styling. Terminals without a Nerd
	// Font can still use the colors and layout, though glyphs may look different.
	iconMonitor   = "\uf108" // nf-fa-desktop
	iconSatellite = "\uf1de" // nf-fa-sliders
	iconFiles     = "\uf07b" // nf-fa-folder
	iconNetwork   = "\uf0ac" // nf-fa-globe
	iconUSB       = "\uf1e6" // nf-fa-plug
	iconStatus    = "\uf080" // nf-fa-bar-chart
	iconPreset    = "\uf02e" // nf-fa-bookmark
	iconStar      = "\uf005" // nf-fa-star
	iconChevron   = "\uf054" // nf-fa-chevron-right
	iconCheck     = "\uf00c" // nf-fa-check
	iconCross     = "\uf00d" // nf-fa-times
	iconWarning   = "\uf071" // nf-fa-exclamation-triangle
	iconError     = "\uf057" // nf-fa-times-circle
	iconInfo      = "\uf05a" // nf-fa-info-circle
	iconBolt      = "\uf0e7" // nf-fa-bolt
	iconCircle    = "\uf111" // nf-fa-circle
)

var (
	styleBorder      = lipgloss.NewStyle().Foreground(lipgloss.Color(colorBorder))
	styleGlowBorder  = lipgloss.NewStyle().Foreground(lipgloss.Color(colorBorder))
	styleTitleGlow   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorPink))
	styleDividerGlow = lipgloss.NewStyle().Foreground(lipgloss.Color(colorMauve))
	// Nerd Font glyphs use muted foreground colors; selection uses softer accents.
	styleIconNeon     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorGreen))
	styleIconCyan     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorSky))
	styleIconAmber    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorYellow))
	styleIconMagenta  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorPink))
	styleIconLavender = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorMauve))
	styleBrand        = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorPink))
	styleTitleBar     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorText))
	styleTitleSep     = lipgloss.NewStyle().Foreground(lipgloss.Color(colorBorder))
	styleTitle        = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorMauve))
	styleSection      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorSky))
	styleColumnHeader = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color(colorText)).
				Background(lipgloss.Color(colorSurface2))
	styleSelected       = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorBase)).Background(lipgloss.Color(colorPink))
	styleTabActive      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorBase)).Background(lipgloss.Color(colorSky))
	styleTabInactive    = lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext))
	styleButton         = lipgloss.NewStyle().Foreground(lipgloss.Color(colorText)).Background(lipgloss.Color(colorSurface2))
	styleButtonBracket  = styleButton.Copy().Foreground(lipgloss.Color(colorMauve))
	styleButtonKey      = styleButton.Copy().Bold(true).Foreground(lipgloss.Color(colorSky))
	styleButtonLabel    = styleButton.Copy().Foreground(lipgloss.Color(colorPink))
	styleButtonDisabled = lipgloss.NewStyle().Faint(true).Foreground(lipgloss.Color(colorOverlay))
	styleOption         = lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext)).Background(lipgloss.Color(colorSurface))
	styleStatus         = lipgloss.NewStyle().Foreground(lipgloss.Color(colorYellow))
	styleInfo           = lipgloss.NewStyle().Foreground(lipgloss.Color(colorSky))
	styleHint           = lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext))
	styleError          = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorRed))
	styleAccent         = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorPink))
	styleStateRunning   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorTeal))
	styleStateStopped   = lipgloss.NewStyle().Foreground(lipgloss.Color(colorSubtext))
	styleText           = lipgloss.NewStyle().Foreground(lipgloss.Color(colorText))
	styleStateBusy      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorYellow))
	styleFieldFocus     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colorPink))
	styleFieldLabel     = lipgloss.NewStyle().Foreground(lipgloss.Color(colorSky))
	styleInputText      = lipgloss.NewStyle().Foreground(lipgloss.Color(colorText))
	stylePlaceholder    = lipgloss.NewStyle().Faint(true).Italic(true).Foreground(lipgloss.Color(colorOverlay))
	styleCursor         = lipgloss.NewStyle().Foreground(lipgloss.Color(colorBase)).Background(lipgloss.Color(colorPink))
)

// vaporwaveTitle adds Nerd Font glyphs and neon accents without changing labels.
// Keep the icon render as a separate substring for terminal-style assertions.
func vaporwaveTitle(icon string, iconStyle lipgloss.Style, title string) string {
	return iconStyle.Render(icon) +
		styleIconCyan.Render(" "+iconStar+" ") +
		styleBrand.Render("OMP//SANDBOX") +
		styleTitleSep.Render(" "+iconChevron+" ") +
		styleTitleBar.Render(title)
}

// actionButton describes one persistent bottom-bar command. Disabled actions
// stay visible in parentheses so the menu never hides what the screen offers.
type actionButton struct {
	Key     string
	Label   string
	Enabled bool
}

// configureTerminalColors chooses an explicit profile because termenv treats
// CI=true as a non-TTY even when the TUI is running in a real PTY. NO_COLOR is
// still honored (text markers remain useful without color).
func configureTerminalColors() {
	if os.Getenv("NO_COLOR") != "" {
		lipgloss.SetColorProfile(termenv.Ascii)
		return
	}
	term := strings.ToLower(os.Getenv("TERM"))
	colorTerm := strings.ToLower(os.Getenv("COLORTERM"))
	switch {
	case colorTerm == "truecolor" || colorTerm == "24bit":
		lipgloss.SetColorProfile(termenv.TrueColor)
	case strings.Contains(term, "256color"):
		lipgloss.SetColorProfile(termenv.ANSI256)
	case strings.Contains(term, "color") || term == "xterm" || term == "linux":
		lipgloss.SetColorProfile(termenv.ANSI)
	default:
		lipgloss.SetColorProfile(termenv.ANSI256)
	}
}

type confirmKind int

const (
	confirmShareMode confirmKind = iota + 1
	confirmShareRemove
	confirmNetworkRemove
	confirmUSBAdd
	confirmVMStop
	confirmDestroy
	confirmApplyPreset
	confirmPresetDelete
	confirmOMPProfileDelete
)

// confirmState is an explicit, fail-safe confirmation. Every confirmation
// starts with "No" selected so that a stray Enter never performs a dangerous
// action.
type confirmState struct {
	kind         confirmKind
	title        string
	lines        []string
	yes          bool
	name         string
	source       string
	targetMode   policy.Mode
	id           string
	desc         string
	selector     protocol.USBSelector
	presetName   string
	presetPolicy policy.Policy
}

func newConfirm(kind confirmKind, title string, lines ...string) *confirmState {
	return &confirmState{kind: kind, title: title, lines: lines, yes: false}
}

func (c *confirmState) render(width int) []string {
	out := []string{styleAccent.Render(iconWarning+" ") + styleTitle.Render(c.title), ""}
	for _, line := range c.lines {
		out = append(out, wrapStyled(line, width, styleText)...)
	}
	out = append(out, "")
	if c.yes {
		out = append(out, "  "+styleOption.Render("  No  ")+"  "+styleSelected.Render(" "+iconCheck+" Yes ")+"    "+
			styleHint.Render("[Enter confirms; n/Esc cancels]"))
	} else {
		out = append(out, "  "+styleSelected.Render(" "+iconCross+" No ")+"  "+styleOption.Render("  Yes  ")+"    "+
			styleHint.Render("[Enter cancels; choose Yes or press y to confirm]"))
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
		exe = "ompbox"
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
	plain := stripANSI(s)
	fit := func(max int) string {
		var b strings.Builder
		used := 0
		for _, r := range plain {
			rw := lipgloss.Width(string(r))
			if used+rw > max {
				break
			}
			b.WriteRune(r)
			used += rw
		}
		return b.String()
	}
	if width <= 3 {
		return fit(width)
	}
	return fit(width-3) + "..."
}

func padRight(s string, width int) string {
	if width <= 0 {
		return ""
	}
	w := lipgloss.Width(s)
	if w >= width {
		return truncateLine(s, width)
	}
	return s + strings.Repeat(" ", width-w)
}

// padANSI pads to exactly width without stripping ANSI styling from s.
func padANSI(s string, width int) string {
	if width <= 0 {
		return ""
	}
	s = truncateLine(s, width)
	if w := lipgloss.Width(s); w < width {
		s += strings.Repeat(" ", width-w)
	}
	return s
}

func highlightRow(s string, width int) string {
	return styleSelected.Render(padANSI(truncateLine(s, width), width))
}

func actionButtonToken(a actionButton) (plain, styled string) {
	if !a.Enabled {
		plain = "(" + a.Key + " " + a.Label + ")"
		return plain, styleButtonDisabled.Render(plain)
	}
	plain = "[" + a.Key + " " + a.Label + "]"
	styled = styleButtonBracket.Render("[") +
		styleButtonKey.Render(a.Key) +
		styleButtonLabel.Render(" "+a.Label) +
		styleButtonBracket.Render("]")
	return plain, styled
}

func confirmActionButtons() []actionButton {
	return []actionButton{
		{Key: "y/Y", Label: "Yes", Enabled: true},
		{Key: "n/Esc", Label: "No", Enabled: true},
		{Key: "Left/Right", Label: "Toggle", Enabled: true},
		{Key: "Enter", Label: "Apply", Enabled: true},
		{Key: "q", Label: "Quit", Enabled: true},
	}
}

func helpActionButtons() []actionButton {
	return []actionButton{
		{Key: "?/Esc", Label: "Close", Enabled: true},
		{Key: "q", Label: "Quit", Enabled: true},
	}
}

func renderActionButtons(width int, actions []actionButton) []string {
	if width <= 0 || len(actions) == 0 {
		return nil
	}
	var lines []string
	var current strings.Builder
	currentWidth := 0
	for _, action := range actions {
		plain, styled := actionButtonToken(action)
		if lipgloss.Width(plain) > width {
			plain = truncateLine(plain, width)
			styled = styleButtonDisabled.Render(plain)
			if action.Enabled {
				styled = styleButton.Render(plain)
			}
		}
		w := lipgloss.Width(plain)
		if currentWidth > 0 && currentWidth+1+w > width {
			lines = append(lines, current.String())
			current.Reset()
			currentWidth = 0
		}
		if currentWidth > 0 {
			current.WriteByte(' ')
			currentWidth++
		}
		current.WriteString(styled)
		currentWidth += w
	}
	if currentWidth > 0 {
		lines = append(lines, current.String())
	}
	return lines
}

func frameInnerWidth(width int) int {
	if width > 4 {
		return width - 4
	}
	if width > 0 {
		return width
	}
	return 76
}

type framedMenuPlan struct {
	innerWidth int
	innerRows  int
	top        []string
	status     []string
	buttons    []string
	bodyRows   int
	divider    bool
}

// planFramedMenu reserves the framed action buttons first. The status lines are
// trimmed from the oldest/top lines when height is tight, so current errors at
// the bottom of status remain visible and the action bar is never dropped.
func planFramedMenu(width, height int, top, status []string, actions []actionButton) framedMenuPlan {
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 24
	}
	plan := framedMenuPlan{innerWidth: frameInnerWidth(width)}
	if height > 2 {
		plan.innerRows = height - 2
	} else {
		plan.innerRows = 1
	}
	plan.buttons = renderActionButtons(plan.innerWidth, actions)
	if len(plan.buttons) > plan.innerRows {
		plan.buttons = plan.buttons[len(plan.buttons)-plan.innerRows:]
	}
	if plan.innerRows > len(plan.buttons) {
		plan.divider = true
	}
	available := plan.innerRows - len(plan.buttons)
	if plan.divider {
		available--
	}
	if available < 0 {
		available = 0
	}
	plan.top = top
	if len(plan.top) > available {
		plan.top = plan.top[:available]
	}
	available -= len(plan.top)
	plan.status = status
	if len(plan.status) > available {
		if available <= 0 {
			plan.status = nil
		} else {
			// Keep the newest/error-bearing lines closest to the action bar.
			plan.status = plan.status[len(plan.status)-available:]
		}
	}
	available -= len(plan.status)
	if available < 0 {
		available = 0
	}
	plan.bodyRows = available
	return plan
}

func menuBodyRows(width, height int, top, status []string, actions []actionButton) int {
	return planFramedMenu(width, height, top, status, actions).bodyRows
}

func topBorderLine(width int, title string) string {
	if width <= 0 {
		return ""
	}
	if width == 1 {
		return styleBorder.Render("╔")
	}
	inner := width - 2
	if inner <= 4 {
		return styleGlowBorder.Render("╔" + strings.Repeat("═", inner) + "╗")
	}
	const prefix = "═ "
	const suffix = " "
	const titleOrnament = " " + iconStar + " "
	maxTitle := inner - lipgloss.Width(prefix) - lipgloss.Width(suffix) - lipgloss.Width(titleOrnament)
	if maxTitle < 1 {
		return styleGlowBorder.Render("╔" + strings.Repeat("═", inner) + "╗")
	}
	title = sanitize(title)
	styledTitle := title
	if lipgloss.Width(title) > maxTitle {
		title = truncateLine(title, maxTitle)
		styledTitle = title
	}
	if !strings.ContainsRune(styledTitle, '\x1b') {
		styledTitle = styleTitleBar.Render(styledTitle)
	}
	fill := inner - lipgloss.Width(prefix) - lipgloss.Width(title) - lipgloss.Width(suffix) - lipgloss.Width(titleOrnament)
	if fill < 0 {
		fill = 0
	}
	return styleGlowBorder.Render("╔"+prefix) +
		styledTitle +
		styleBorder.Render(suffix+strings.Repeat("═", fill)) +
		styleTitleGlow.Render(titleOrnament) +
		styleGlowBorder.Render("╗")
}

func bottomBorderLine(width int) string {
	if width <= 0 {
		return ""
	}
	if width == 1 {
		return styleGlowBorder.Render("╚")
	}
	middle := width - 2
	ornament := " " + iconStar + " "
	if middle < lipgloss.Width(ornament) {
		ornament = iconStar
	}
	if middle < 1 {
		return styleGlowBorder.Render("╚" + strings.Repeat("═", width-2) + "╝")
	}
	left := (middle - lipgloss.Width(ornament)) / 2
	right := middle - lipgloss.Width(ornament) - left
	return styleGlowBorder.Render("╚"+strings.Repeat("═", left)) +
		styleTitleGlow.Render(ornament) +
		styleGlowBorder.Render(strings.Repeat("═", right)+"╝")
}

func dividerBorderLine(width int) string {
	if width <= 0 {
		return ""
	}
	if width == 1 {
		return styleGlowBorder.Render("╠")
	}
	middle := width - 2
	ornament := " " + iconBolt + " "
	if middle < lipgloss.Width(ornament) {
		ornament = iconBolt
	}
	if middle < lipgloss.Width(ornament) {
		return styleGlowBorder.Render("╠" + strings.Repeat("═", width-2) + "╣")
	}
	left := (middle - lipgloss.Width(ornament)) / 2
	right := middle - lipgloss.Width(ornament) - left
	return styleGlowBorder.Render("╠"+strings.Repeat("═", left)) +
		styleDividerGlow.Render(ornament) +
		styleGlowBorder.Render(strings.Repeat("═", right)+"╣")
}

// composeFramedMenu paints a full-screen ncurses-style panel: framed title,
// optional tabs, scrolling body, status/error lines, divider, persistent action
// buttons, and bottom border. The action bar is reserved before body/status
// layout so it remains visible at every supported terminal size.
func composeFramedMenu(width, height int, title string, top, body, status []string, actions []actionButton) string {
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 24
	}
	plan := planFramedMenu(width, height, top, status, actions)
	if len(body) > plan.bodyRows {
		body = body[:plan.bodyRows]
	}
	lines := make([]string, 0, height)
	lines = append(lines, topBorderLine(width, title))
	push := func(line string) {
		content := padANSI(truncateLine(line, plan.innerWidth), plan.innerWidth)
		lines = append(lines, styleGlowBorder.Render("║ ")+content+styleGlowBorder.Render(" ║"))
	}
	for _, line := range plan.top {
		push(line)
	}
	for _, line := range body {
		push(line)
	}
	for i := len(body); i < plan.bodyRows; i++ {
		push("")
	}
	for _, line := range plan.status {
		push(line)
	}
	if plan.divider {
		lines = append(lines, dividerBorderLine(width))
	}
	for _, line := range plan.buttons {
		push(line)
	}
	lines = append(lines, bottomBorderLine(width))
	if len(lines) > height {
		lines = lines[:height]
	}
	return clipLines(lines, width, height)
}

func sanitize(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}

// wrapPlainLines wraps plain (non-styled) lines to width while leaving styled
// title lines intact. Used for framed help and form guidance.
func wrapPlainLines(lines []string, width int) []string {
	if width <= 0 {
		return lines
	}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.ContainsRune(line, '\x1b') {
			out = append(out, line)
			continue
		}
		out = append(out, wrapText(line, width)...)
	}
	return out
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
		for len(rs) > 0 {
			used := 0
			cut := 0
			for cut < len(rs) {
				rw := lipgloss.Width(string(rs[cut]))
				if cut > 0 && used+rw > width {
					break
				}
				used += rw
				cut++
				if used >= width {
					break
				}
			}
			if cut == 0 {
				cut = 1
			}
			out = append(out, string(rs[:cut]))
			rs = rs[cut:]
		}
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out
}

func wrapStyled(text string, width int, style lipgloss.Style) []string {
	lines := wrapText(text, width)
	for i := range lines {
		lines[i] = style.Render(lines[i])
	}
	return lines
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
