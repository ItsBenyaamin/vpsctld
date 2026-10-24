package tui

import (
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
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
// they belong to; empty when there is no active (in-sync) completion.
func (m *model) pathSuggestLine() string {
	c := &m.pathComp
	if len(c.names) == 0 || c.value == "" {
		return ""
	}
	ti := m.pathInput()
	if ti == nil || ti.Value() != c.value {
		return ""
	}
	return dimStyle.Render("  " + strings.Join(c.names, "  "))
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
