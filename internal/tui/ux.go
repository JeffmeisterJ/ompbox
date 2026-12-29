package tui

import (
	"os"
	"sort"
	"strings"
)

func glyph(nerd, ascii string) string {
	if os.Getenv("OMPBOX_TUI_ASCII") != "" {
		return ascii
	}
	return nerd
}

func busyStatusLine(busy map[string]bool) string {
	labels := map[string]string{"fs": "filesystem", "net": "network", "usb": "USB", "vm": "VM", "preset": "preset"}
	keys := make([]string, 0, len(busy))
	for key, active := range busy {
		if active {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		label := labels[key]
		if label == "" {
			label = key
		}
		parts = append(parts, label)
	}
	return "request in progress: " + strings.Join(parts, ", ")
}

func fitFormLines(lines []string, rows int, err string) []string {
	if rows <= 0 {
		return nil
	}
	var errorLines []string
	if err != "" {
		errorLines = append(errorLines, "", styleError.Render("! "+err))
	}
	if len(errorLines) > rows {
		return errorLines[:rows]
	}
	available := rows - len(errorLines)
	if len(lines) > available {
		lines = lines[:available]
	}
	return append(lines, errorLines...)
}

func formQuitKey(key string, textFocused bool) bool {
	return key == "q" && !textFocused
}
