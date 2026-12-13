package tui

import (
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

// wcagContrast is the WCAG 2.x contrast ratio between two #RRGGBB colors.
func wcagContrast(a, b string) float64 {
	lum := func(hex string) float64 {
		f := func(c float64) float64 {
			if c <= 0.03928 {
				return c / 12.92
			}
			return math.Pow((c+0.055)/1.055, 2.4)
		}
		rgb := make([]float64, 3)
		for i := 0; i < 3; i++ {
			v, _ := strconv.ParseUint(hex[1+i*2:3+i*2], 16, 8)
			rgb[i] = f(float64(v) / 255)
		}
		return 0.2126*rgb[0] + 0.7152*rgb[1] + 0.0722*rgb[2]
	}
	l1, l2 := lum(a), lum(b)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

// TestTokenContrast: every text-bearing token in both sets reaches
// ≥4.5:1 against its assumed background (DESIGN.md body floor).
func TestTokenContrast(t *testing.T) {
	sets := []struct {
		name string
		set  tokens
		bg   string
	}{
		{"dark", darkTokens, "#0B0F14"},
		{"light", lightTokens, "#FFFFFF"},
	}
	for _, s := range sets {
		for name, fg := range map[string]string{
			"fg": s.set.fg, "dim": s.set.dim, "accent": s.set.accent,
			"ok": s.set.ok, "warn": s.set.warn, "err": s.set.err, "panelTitle": s.set.panelTitle,
		} {
			if got := wcagContrast(fg, s.bg); got < 4.5 {
				t.Errorf("%s %s %s on %s: contrast %.2f < 4.5", s.name, name, fg, s.bg, got)
			}
		}
		if got := wcagContrast(s.set.selFg, s.set.selBg); got < 4.5 {
			t.Errorf("%s selBg: %.2f < 4.5", s.name, got)
		}
		if got := wcagContrast(s.set.dangerFg, s.set.dangerBg); got < 4.5 {
			t.Errorf("%s dangerBg: %.2f < 4.5", s.name, got)
		}
	}
}

// TestPanelShape: titled border on top, exact outer size, body clipped.
func TestPanelShape(t *testing.T) {
	p := panel("Title", "one\ntwo\nthree\nfour", 20, 4)
	lines := strings.Split(p, "\n")
	if len(lines) != 4 {
		t.Fatalf("panel lines = %d, want 4:\n%s", len(lines), p)
	}
	for i, l := range lines {
		if w := lipgloss.Width(l); w != 20 {
			t.Errorf("line %d width = %d, want 20: %q", i, w, l)
		}
	}
	if !strings.Contains(lines[0], "Title") || !strings.HasPrefix(lines[0], "┌") {
		t.Errorf("title not in top border: %q", lines[0])
	}
	if strings.Contains(p, "one") {
		t.Errorf("tall body should tail-clip the first line:\n%s", p)
	}
	if !strings.Contains(p, "four") {
		t.Errorf("last body line missing:\n%s", p)
	}
	// Natural size: widest line + borders/padding.
	n := panel("T", "x\nlonger line", 0, 0)
	for _, l := range strings.Split(n, "\n") {
		if w := lipgloss.Width(l); w != 15 {
			t.Errorf("natural panel width = %d, want 15: %q", w, l)
		}
	}
}

// TestGaugeAndSparkline: clamping, empty baseline, flat data.
func TestGaugeAndSparkline(t *testing.T) {
	g := gauge("xfer", 0.5, 30, "")
	if lipgloss.Width(g) != 30 {
		t.Errorf("gauge width = %d, want 30: %q", lipgloss.Width(g), g)
	}
	if !strings.Contains(g, "50%") {
		t.Errorf("gauge missing pct: %q", g)
	}
	if over := gauge("", 1.7, 10, ""); !strings.Contains(over, "100%") {
		t.Errorf("over-100 gauge not clamped: %q", over)
	}
	if empty := sparkline(nil, 6); lipgloss.Width(empty) != 6 || !strings.Contains(empty, "▁") {
		t.Errorf("empty sparkline = %q, want baseline", empty)
	}
	if flat := sparkline([]float64{5, 5, 5}, 3); strings.Contains(flat, "█") {
		t.Errorf("flat sparkline invented variation: %q", flat)
	}
	rising := sparkline([]float64{0, 10}, 2)
	if !strings.Contains(rising, "▁") || !strings.Contains(rising, "█") {
		t.Errorf("rising sparkline = %q", rising)
	}
}

// TestLightTokensRender: the light set builds styles and renders text
// (unit-level verification; no light TTY needed).
func TestLightTokensRender(t *testing.T) {
	title, dimS, errS, sel, key, quit, quitSel, label, value, status, sidebar, modal := stylesFor(lightTokens)
	for name, s := range map[string]lipgloss.Style{
		"title": title, "dim": dimS, "err": errS, "sel": sel, "key": key,
		"quit": quit, "quitSel": quitSel, "label": label, "value": value,
		"status": status, "sidebar": sidebar, "modal": modal,
	} {
		_ = s.Render("x")
		_ = name
	}
	if lightTokens.panelTitle != "#0369A1" {
		t.Fatal("light panelTitle drifted")
	}
}
