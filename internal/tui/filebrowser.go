package tui

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// dirEntry is one navigable subdirectory in the share-source browser.
type dirEntry struct {
	Name string
}

// dirBrowser is a small synchronous directory navigator for choosing a
// filesystem share source. Shares are whole directories only, so files are not
// listed and the current directory is the selected source.
type dirBrowser struct {
	dir        string
	entries    []dirEntry
	sel        int
	showHidden bool
	err        string
}

func defaultBrowserDir() string {
	if wd, err := os.Getwd(); err == nil {
		if fi, statErr := os.Stat(wd); statErr == nil && fi.IsDir() {
			return wd
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		if fi, statErr := os.Stat(home); statErr == nil && fi.IsDir() {
			return home
		}
	}
	return "/"
}

func newDirBrowser(start string) *dirBrowser {
	b := &dirBrowser{}
	if strings.TrimSpace(start) == "" {
		start = defaultBrowserDir()
	}
	if err := b.changeDir(start, ""); err != nil {
		// A deleted last-added directory or unreadable CWD should not block
		// opening the form; try CWD, then fall back to root.
		if fallback := defaultBrowserDir(); fallback != start {
			if err = b.changeDir(fallback, ""); err == nil {
				return b
			}
		}
		_ = b.changeDir("/", "")
	}
	return b
}

func (b *dirBrowser) changeDir(dir, selectName string) error {
	if strings.TrimSpace(dir) == "" {
		dir = "/"
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		b.err = err.Error()
		return err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		b.err = err.Error()
		return err
	}
	if !fi.IsDir() {
		err = &os.PathError{Op: "open", Path: abs, Err: os.ErrInvalid}
		b.err = "not a directory"
		return err
	}
	raw, err := os.ReadDir(abs)
	if err != nil {
		b.err = err.Error()
		return err
	}
	entries := make([]dirEntry, 0, len(raw))
	for _, de := range raw {
		name := de.Name()
		if !b.showHidden && strings.HasPrefix(name, ".") {
			continue
		}
		full := filepath.Join(abs, name)
		info, statErr := os.Stat(full)
		if statErr != nil || !info.IsDir() {
			continue
		}
		entries = append(entries, dirEntry{Name: name})
	}
	sort.Slice(entries, func(i, j int) bool {
		a := strings.ToLower(entries[i].Name)
		c := strings.ToLower(entries[j].Name)
		if a == c {
			return entries[i].Name < entries[j].Name
		}
		return a < c
	})
	sel := 0
	if selectName != "" {
		for i := range entries {
			if entries[i].Name == selectName {
				sel = i
				break
			}
		}
	}
	b.dir = abs
	b.entries = entries
	b.sel = sel
	b.err = ""
	return nil
}

func (b *dirBrowser) selectedName() string {
	if len(b.entries) == 0 {
		return ""
	}
	return b.entries[clampIndex(b.sel, len(b.entries))].Name
}

func (b *dirBrowser) move(delta int) {
	if len(b.entries) == 0 {
		return
	}
	b.sel = clampIndex(b.sel+delta, len(b.entries))
	b.err = ""
}

func (b *dirBrowser) page(delta, rows int) {
	if rows < 1 {
		rows = 1
	}
	if len(b.entries) == 0 {
		return
	}
	b.sel = clampIndex(b.sel+delta*rows, len(b.entries))
	b.err = ""
}

func (b *dirBrowser) home(end bool) {
	if len(b.entries) == 0 {
		return
	}
	if end {
		b.sel = len(b.entries) - 1
	} else {
		b.sel = 0
	}
	b.err = ""
}

func (b *dirBrowser) enter() error {
	if len(b.entries) == 0 {
		return nil
	}
	name := b.selectedName()
	if name == "" {
		return nil
	}
	return b.changeDir(filepath.Join(b.dir, name), "")
}

func (b *dirBrowser) parent() error {
	if b.dir == "/" || b.dir == "" {
		return nil
	}
	oldBase := filepath.Base(b.dir)
	parent := filepath.Dir(b.dir)
	return b.changeDir(parent, oldBase)
}

func (b *dirBrowser) toggleHidden() error {
	b.showHidden = !b.showHidden
	return b.changeDir(b.dir, b.selectedName())
}

func (b *dirBrowser) refresh() error {
	return b.changeDir(b.dir, b.selectedName())
}

func (b *dirBrowser) render(width, rows int, focused bool) []string {
	if rows <= 0 {
		return nil
	}
	if width <= 0 {
		width = 76
	}
	out := make([]string, 0, rows)
	if b.err != "" {
		out = append(out, styleError.Render(iconError+" "+truncateLine(b.err, max(1, width-2))))
		if len(out) >= rows {
			return out
		}
	}
	entryRows := rows - len(out)
	if len(b.entries) == 0 {
		if entryRows > 0 {
			out = append(out, styleHint.Render("  (no subdirectories)"))
		}
		return out
	}
	b.sel = clampIndex(b.sel, len(b.entries))
	start, end := window(len(b.entries), b.sel, entryRows)
	maxName := width - 4
	if maxName < 1 {
		maxName = 1
	}
	for i := start; i < end; i++ {
		name := truncateLine(b.entries[i].Name, maxName)
		if i == b.sel {
			plain := iconChevron + " " + iconFiles + " " + name
			if focused {
				out = append(out, highlightRow(plain, width))
			} else {
				out = append(out, styleOption.Render(padANSI(truncateLine(plain, width), width)))
			}
			continue
		}
		out = append(out, "  "+styleIconCyan.Render(iconFiles)+" "+styleInputText.Render(name))
	}
	return out
}

// truncateLeft keeps the tail of a path so the current directory name remains
// visible while the leading components are abbreviated.
func truncateLeft(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= width {
		return s
	}
	if width == 1 {
		return "…"
	}
	rs := []rune(s)
	for len(rs) > 0 && lipgloss.Width("…"+string(rs)) > width {
		rs = rs[1:]
	}
	return "…" + string(rs)
}
