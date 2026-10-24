package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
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
