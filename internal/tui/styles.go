package tui

import "github.com/charmbracelet/lipgloss"

// tokens is one semantic color set (DESIGN.md). Page code uses the
// exported-by-role styles below, never raw colors. Both sets keep body
// text at ≥4.5:1 against their assumed background (dark #0B0F14, light
// white): dark fg 16.3, dim 9.0, accent 10.6, ok 11.0, warn 11.5, err 7.0;
// light fg 17.7, dim 7.6, accent 5.9, ok 5.0, warn 5.0, err 6.5; white on
// selBg 7.3 dark / 5.9 light. Verified in TestTokenContrast.
type tokens struct {
	fg, dim, accent, ok, warn, err string
	border, panelTitle             string
	selBg, selFg                   string
	gaugeFill, gaugeEmpty          string
	dangerBg, dangerFg             string
}

var darkTokens = tokens{
	fg: "#E6EDF3", dim: "#9DB4C8", accent: "#22D3EE",
	ok: "#4ADE80", warn: "#FBBF24", err: "#F87171",
	border: "#2E4258", panelTitle: "#22D3EE",
	selBg: "#155E75", selFg: "#FFFFFF",
	gaugeFill: "#22D3EE", gaugeEmpty: "#3B4A5E",
	dangerBg: "#B91C1C", dangerFg: "#FFFFFF",
}

var lightTokens = tokens{
	fg: "#111827", dim: "#475569", accent: "#0369A1",
	ok: "#15803D", warn: "#B45309", err: "#B91C1C",
	border: "#64748B", panelTitle: "#0369A1",
	selBg: "#0369A1", selFg: "#FFFFFF",
	gaugeFill: "#0284C7", gaugeEmpty: "#CBD5E1",
	dangerBg: "#B91C1C", dangerFg: "#FFFFFF",
}

// darkBackground reports the detected terminal background (queried once at
// startup). lipgloss.HasDarkBackground is the single detection point; the
// unexported var lets tests exercise the light set without a TTY.
var darkBackground = lipgloss.HasDarkBackground()

// tk is the active token set.
var tk = tokensFor(darkBackground)

func tokensFor(dark bool) tokens {
	if dark {
		return darkTokens
	}
	return lightTokens
}

// stylesFor builds the legacy-named style vars from a token set so both
// sets can be rendered (and contrast-checked) independently of detection.
func stylesFor(t tokens) (title, dim, errS, sel, key, quit, quitSel, label, value, status, sidebar, modal lipgloss.Style) {
	title = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(t.panelTitle))
	dim = lipgloss.NewStyle().Foreground(lipgloss.Color(t.dim))
	errS = lipgloss.NewStyle().Foreground(lipgloss.Color(t.err))
	sel = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(t.selFg)).Background(lipgloss.Color(t.selBg))
	key = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(t.fg))
	quit = lipgloss.NewStyle().Foreground(lipgloss.Color(t.err))
	quitSel = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(t.dangerFg)).Background(lipgloss.Color(t.dangerBg))
	label = lipgloss.NewStyle().Foreground(lipgloss.Color(t.dim))
	value = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(t.fg))
	status = lipgloss.NewStyle().Background(lipgloss.Color(t.selBg)).Foreground(lipgloss.Color(t.selFg)).Padding(0, 1)
	sidebar = lipgloss.NewStyle().
		Border(lipgloss.NormalBorder()).
		BorderForeground(lipgloss.Color(t.border)).
		Padding(0, 1)
	modal = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color(t.accent)).
		Padding(0, 2)
	return
}

var (
	titleStyle, dimStyle, errStyle, selStyle, keyStyle, quitStyle, quitSelStyle, labelStyle, valueStyle, statusStyle, sidebarStyle, modalStyle = stylesFor(tk)
	accentStyle                                                                                                                                = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(tk.accent))
	okStyle                                                                                                                                    = lipgloss.NewStyle().Foreground(lipgloss.Color(tk.ok))
	warnStyle                                                                                                                                  = lipgloss.NewStyle().Foreground(lipgloss.Color(tk.warn))
	borderStyle                                                                                                                                = lipgloss.NewStyle().Foreground(lipgloss.Color(tk.border))
)

// hint renders a key binding: the key in bold, the description dim.
func hint(keys, desc string) string {
	return keyStyle.Render(keys) + " " + dimStyle.Render(desc)
}
