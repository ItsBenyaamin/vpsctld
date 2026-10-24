package tui

import (
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/lipgloss"
)

// completionState tracks Tab-completion inside local path inputs. value is
// the field content as completion last wrote it — when typing changes the
// value, the state (and its suggestion line) go stale. Directory candidates
// carry a trailing "/" so completing a folder lands ready for the next level.
type completionState struct {
	value string
	base  string   // directory portion, display form ("" or trailing "/")
	names []string // matching entries under base; dirs end in "/"
	idx   int      // selected candidate while cycling; -1 = none yet
}

// pathInput returns the focused local-path text input, or nil when the
// current step is not a local path prompt (download directory, upload
// local source, vault export/import path). Tab completes only in these.
func (m *model) pathInput() *textinput.Model {
	if !m.contentFocused {
		return nil
	}
	switch m.page {
	case pageSettings:
		if m.settings.step == settingsDownload {
			return &m.settings.input
		}
	case pageFiles:
		if m.files.step == filesLocal {
			return &m.files.input
		}
	case pageVault:
		if m.vaultPage.step == vaultPath {
			return &m.vaultPage.input
		}
	}
	return nil
}

// pathComplete extends the input to the longest common prefix of the
// matching entries in its directory. While the value stays as completion
// wrote it, each further Tab cycles through the matches; a unique match
// fills completely (folders gain the trailing "/"). No match or an
// unreadable directory leaves the input untouched.
func (m *model) pathComplete(ti *textinput.Model) {
	raw := ti.Value()
	if m.pathComp.value != raw {
		m.pathComp = completionState{}
	}
	if len(m.pathComp.names) > 0 {
		m.pathComp.idx = (m.pathComp.idx + 1) % len(m.pathComp.names)
		next := m.pathComp.base + m.pathComp.names[m.pathComp.idx]
		ti.SetValue(next)
		m.pathComp.value = next
		return
	}

	base, file := splitPath(raw)
	listDir := expandHome(base)
	if listDir == "" {
		listDir = "."
	}
	entries, err := os.ReadDir(listDir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), file) {
			continue
		}
		if e.IsDir() {
			names = append(names, e.Name()+"/")
		} else {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return
	}
	next := base + longestCommonPrefix(names)
	ti.SetValue(next)
	idx := -1
	if len(names) == 1 {
		names = nil // unique match — nothing left to cycle
	}
	m.pathComp = completionState{value: next, base: base, names: names, idx: idx}
}

// pathSuggestLine renders the current completion candidates for the field
// they belong to; empty when there is no active (in-sync) completion. The
// candidates are wrapped to the space left inside the modal (the download
// dialog is grown 1.5x afterwards, so its natural width is capped at 2/3),
// capped at maxSuggest candidates, and rendered bright white — the old dim
// gray was unreadable on most themes.
func (m *model) pathSuggestLine() string {
	c := &m.pathComp
	if len(c.names) == 0 || c.value == "" {
		return ""
	}
	ti := m.pathInput()
	if ti == nil || ti.Value() != c.value {
		return ""
	}
	names := c.names
	hidden := 0
	if len(names) > maxSuggest {
		hidden = len(names) - maxSuggest
		names = names[:maxSuggest]
	}
	parts := make([]string, len(names))
	for i, n := range names {
		// The cycling candidate stands out so the user sees where Tab goes.
		if i == c.idx {
			parts[i] = selStyle.Render(n)
		} else {
			parts[i] = valueStyle.Render(n)
		}
	}
	if hidden > 0 {
		parts = append(parts, dimStyle.Render("… +"+strconv.Itoa(hidden)+" more"))
	}
	lines := wrapTokens(parts, "  ", m.suggestWidth())
	for i := range lines {
		lines[i] = "  " + lines[i]
	}
	return strings.Join(lines, "\n")
}

// maxSuggest caps how many candidates are listed; a huge directory would
// otherwise bury the dialog under hundreds of lines.
const maxSuggest = 24

// suggestWidth is the usable text width for the suggestion block: the
// content pane minus the modal border/padding and the 2-cell indent. The
// settings download dialog is dialogScaled — its natural content must stay
// within 2/3 of the pane so the 1.5x box still fits.
func (m *model) suggestWidth() int {
	cols, _ := m.paneSize()
	w := cols - 2 - 4 - 2 // border + padding + indent
	if m.page == pageSettings && m.settings.step == settingsDownload {
		w = w * 2 / 3
	}
	if w < 24 {
		w = 24
	}
	return w
}

// wrapTokens greedy-wraps already-styled tokens joined by sep so every
// line stays within width. Tokens are measured with lipgloss.Width (ANSI
// aware); a token longer than the line is hard-truncated.
func wrapTokens(tokens []string, sep string, width int) []string {
	var lines []string
	cur, curW := "", 0
	flush := func() {
		if cur != "" {
			lines = append(lines, cur)
			cur, curW = "", 0
		}
	}
	for _, t := range tokens {
		tw := lipgloss.Width(t)
		if tw > width {
			t, tw = truncateANSI(t, width)
		}
		switch {
		case cur == "":
			cur, curW = t, tw
		case curW+lipgloss.Width(sep)+tw <= width:
			cur += sep + t
			curW += lipgloss.Width(sep) + tw
		default:
			flush()
			cur, curW = t, tw
		}
	}
	flush()
	return lines
}

// truncateANSI shortens a styled string to width cells, keeping the ANSI
// reset so the style doesn't leak past the cut.
func truncateANSI(s string, width int) (string, int) {
	if width <= 0 {
		return "", 0
	}
	out := make([]byte, 0, len(s))
	w := 0
	for i := 0; i < len(s); {
		if s[i] == '\x1b' {
			j := i + 1
			for j < len(s) && s[j] != 'm' {
				j++
			}
			if j < len(s) {
				out = append(out, s[i:j+1]...)
				i = j + 1
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		w++ // every non-ANSI rune counts as one cell (filenames are single-width)
		if w > width {
			out = append(out, "\x1b[0m"...)
			return string(out), width
		}
		out = append(out, s[i:i+size]...)
		i += size
	}
	return string(out), w
}

// splitPath splits a typed path into the directory portion (display form,
// kept verbatim including "~") and the file-name prefix being completed.
func splitPath(raw string) (base, file string) {
	if i := strings.LastIndex(raw, "/"); i >= 0 {
		return raw[:i+1], raw[i+1:]
	}
	return "", raw
}

func longestCommonPrefix(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	p := ss[0]
	for _, s := range ss[1:] {
		for !strings.HasPrefix(s, p) {
			p = p[:len(p)-1]
		}
	}
	return p
}
