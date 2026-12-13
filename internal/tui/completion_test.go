package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

func completionFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"alpha.txt", "beta.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "alpine"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "delta"), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// completionModel is the upload local-path step with the given value.
func completionModel(dir, value string) *model {
	m := newModel("unused.vps")
	m.page = pageFiles
	m.contentFocused = true
	m.files = filesState{step: filesLocal, input: newInput("local path", false)}
	m.files.input.SetValue(value)
	return m
}

func tab(m *model) {
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
}

func TestTabCompleteAmbiguousCycles(t *testing.T) {
	dir := completionFixture(t)
	m := completionModel(dir, filepath.Join(dir, "al"))

	// First Tab: extend to the common prefix, show the candidates.
	tab(m)
	if got := m.files.input.Value(); got != filepath.Join(dir, "alp") {
		t.Fatalf("after 1st Tab = %q, want %q", got, filepath.Join(dir, "alp"))
	}
	sugg := m.pathSuggestLine()
	if sugg == "" {
		t.Fatal("no suggestion line after ambiguous completion")
	}
	for _, want := range []string{"alpha.txt", "alpine/"} {
		if !strings.Contains(sugg, want) {
			t.Errorf("suggestion %q missing %q", sugg, want)
		}
	}

	// Further Tabs cycle through the matches.
	tab(m)
	if got := m.files.input.Value(); got != filepath.Join(dir, "alpha.txt") {
		t.Fatalf("after 2nd Tab = %q, want alpha.txt", got)
	}
	tab(m)
	if got := m.files.input.Value(); got != dir+"/alpine/" {
		t.Fatalf("after 3rd Tab = %q, want alpine/", got)
	}
	tab(m)
	if got := m.files.input.Value(); got != filepath.Join(dir, "alpha.txt") {
		t.Fatalf("after 4th Tab = %q, want wrap to alpha.txt", got)
	}
}

func TestTabCompleteUniqueAndDir(t *testing.T) {
	dir := completionFixture(t)

	m := completionModel(dir, filepath.Join(dir, "be"))
	tab(m)
	if got := m.files.input.Value(); got != filepath.Join(dir, "beta.txt") {
		t.Fatalf("unique file: %q, want beta.txt", got)
	}
	if s := m.pathSuggestLine(); s != "" {
		t.Errorf("unique completion should leave no candidates, got %q", s)
	}

	m = completionModel(dir, filepath.Join(dir, "d"))
	tab(m)
	if got := m.files.input.Value(); got != dir+"/delta/" {
		t.Fatalf("unique dir: %q, want delta/", got)
	}
}

func TestTabCompleteTildeAndStaleSuggestions(t *testing.T) {
	dir := completionFixture(t)
	m := completionModel(dir, "~/nothing-here")
	// Unreadable base: value untouched, no candidates.
	tab(m)
	if got := m.files.input.Value(); got != "~/nothing-here" {
		t.Fatalf("unreadable dir changed value to %q", got)
	}
	if s := m.pathSuggestLine(); s != "" {
		t.Fatalf("stale suggestions shown: %q", s)
	}

	// Typing after a completion invalidates the candidate line.
	m = completionModel(dir, filepath.Join(dir, "al"))
	tab(m)
	if s := m.pathSuggestLine(); s == "" {
		t.Fatal("expected suggestions before typing")
	}
	m.files.input.SetValue(filepath.Join(dir, "alpx"))
	if s := m.pathSuggestLine(); s != "" {
		t.Fatalf("suggestions survived typing: %q", s)
	}
}

// The candidate block wraps to the modal's usable width instead of one
// endless line (the bug that spilled across the whole screen), stays bright
// white instead of dim gray, and caps huge directories.
func TestSuggestLineWrapsBrightAndCaps(t *testing.T) {
	dir := t.TempDir()
	// 30 long names — the old code joined them into a single unwrapped line.
	var all []string
	for i := 0; i < 30; i++ {
		name := fmt.Sprintf("verylongfilename-%02d-abcdef.log", i)
		all = append(all, name)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := completionModel(dir, filepath.Join(dir, "verylongfilename"))
	m.width, m.height = 120, 40
	// Tests run without a TTY, so lipgloss strips colors — force the real
	// profile on to assert the rendered styles, then restore it.
	prev := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.ANSI256)
	t.Cleanup(func() { lipgloss.SetColorProfile(prev) })
	tab(m)

	sugg := m.pathSuggestLine()
	if sugg == "" {
		t.Fatal("no suggestions")
	}
	// Bright, not dim: candidates render in valueStyle, only the
	// "+N more" tail in dimStyle. Probe-render both token styles so
	// the assertion follows the adaptive token values (dark or light).
	probe := func(s lipgloss.Style) string {
		r := s.Render("probe")
		if i := strings.Index(r, "probe"); i > 0 {
			return r[:i]
		}
		return r
	}
	if !strings.Contains(sugg, probe(valueStyle)) {
		t.Errorf("suggestions should use bright valueStyle: %q", sugg)
	}
	if strings.Contains(sugg, probe(dimStyle)) && !strings.Contains(sugg, "more") {
		t.Errorf("suggestions render dim: %q", sugg)
	}
	// Every wrapped line fits the usable width.
	maxW := m.suggestWidth()
	for _, line := range strings.Split(sugg, "\n") {
		if got := lipgloss.Width(line); got > maxW {
			t.Errorf("line width %d > %d: %q", got, maxW, line)
		}
	}
	// Capped: 24 shown + a "+N more" marker, never all 30.
	if !strings.Contains(sugg, "more") {
		t.Errorf("oversized candidate list should be capped with a more marker: %q", sugg)
	}
	shown := 0
	for _, name := range all {
		if strings.Contains(sugg, name) {
			shown++
		}
	}
	if shown > maxSuggest {
		t.Errorf("showed %d candidates, cap is %d", shown, maxSuggest)
	}
}

// The download-dir dialog is dialogScaled (1.5x): its natural content must
// stay within 2/3 of the pane so the grown box still fits the screen.
func TestSuggestWidthScaledDialog(t *testing.T) {
	m := completionModel("/tmp", "x")
	m.page = pageSettings
	m.settings = settingsState{step: settingsDownload, input: newInput("", false)}
	m.width, m.height = 120, 40
	cols, _ := m.paneSize()
	if got := m.suggestWidth(); got > (cols-8)*2/3 {
		t.Errorf("suggestWidth = %d, want ≤ %d for the scaled dialog", got, (cols-8)*2/3)
	}
	// Non-scaled pages use the full usable width.
	m.page = pageFiles
	m.files = filesState{step: filesLocal, input: newInput("", false)}
	if got := m.suggestWidth(); got <= (cols-8)*2/3 {
		t.Errorf("files suggestWidth = %d, want > the scaled cap", got)
	}
}

// wrapTokens hard-truncates a token longer than the line without leaking
// its ANSI style past the cut.
func TestTruncateANSI(t *testing.T) {
	styled := valueStyle.Render(strings.Repeat("x", 100))
	got, w := truncateANSI(styled, 10)
	if w != 10 {
		t.Fatalf("width = %d, want 10", w)
	}
	if lipgloss.Width(got) != 10 {
		t.Fatalf("rendered width = %d, want 10", lipgloss.Width(got))
	}
	if !strings.HasSuffix(got, "\x1b[0m") {
		t.Fatalf("truncated string must end with a reset: %q", got)
	}
}

// pathInput only reports a path field for the actual path steps.
func TestPathInputGating(t *testing.T) {
	m := completionModel("/tmp", "x")
	if m.pathInput() == nil {
		t.Fatal("files local step should be a path input")
	}
	m.files.step = filesRemoteDest
	if m.pathInput() != nil {
		t.Fatal("remote destination is not a local path input")
	}
	m = newModel("unused.vps")
	m.page = pageSettings
	m.contentFocused = true
	m.settings = settingsState{step: settingsDownload, input: newInput("", false)}
	if m.pathInput() == nil {
		t.Fatal("download dir should be a path input")
	}
	m.settings.step = settingsField
	if m.pathInput() != nil {
		t.Fatal("profile field is not a path input")
	}
	m.contentFocused = false
	m.settings.step = settingsDownload
	if m.pathInput() != nil {
		t.Fatal("sidebar focus must not complete")
	}
}

// Tab is completion-only now. It must never move focus to the sidebar on any
// page — esc is the way back (one esc lands home with the sidebar focused).
func TestTabNeverMovesFocus(t *testing.T) {
	dir := completionFixture(t)
	m := completionModel(dir, filepath.Join(dir, "al"))
	m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if !m.contentFocused {
		t.Fatal("tab in a path input moved focus to the sidebar")
	}
	// A page with no path input: tab is inert, not a focus switch.
	m = newModel("unused.vps")
	m.page = pageCommands
	m.contentFocused = true
	for _, k := range []tea.KeyType{tea.KeyTab, tea.KeyShiftTab} {
		m.Update(tea.KeyMsg{Type: k})
		if !m.contentFocused || m.page != pageCommands {
			t.Fatalf("key %v moved focus/page: focused=%v page=%v", k, m.contentFocused, m.page)
		}
	}
	// Esc still reaches the sidebar.
	m.page = pageFiles
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.page != pageHome || m.contentFocused {
		t.Fatalf("esc: page=%v focused=%v, want home/sidebar", m.page, m.contentFocused)
	}
}
