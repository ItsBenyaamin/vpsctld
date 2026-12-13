package tui

import (
	"fmt"
	"math"
	"strings"

	"github.com/charmbracelet/bubbles/progress"
	"github.com/charmbracelet/lipgloss"
)

// panel renders a btop-style titled bordered box: the title sits in the
// top border, body lines are clipped/padded to the inner rectangle
// (1-cell padding each side). w/h <= 0 means natural size (widest body
// line / line count); an explicit h pads with blank lines so callers can
// pin a footer (session input line) to the bottom.
func panel(title, body string, w, h int) string {
	lines := strings.Split(body, "\n")
	innerW := 0
	for _, l := range lines {
		innerW = max(innerW, lipgloss.Width(l))
	}
	if w > 0 {
		innerW = max(1, w-4) // borders + padding
	}
	// Wrap over-wide lines to the inner width (ANSI-aware via lipgloss
	// reflow); lines that already fit pass through untouched so styled
	// full-width selection bars keep their background to the edge.
	var wrapped []string
	for _, l := range lines {
		if lipgloss.Width(l) > innerW {
			wrapped = append(wrapped, strings.Split(lipgloss.NewStyle().Width(innerW).Render(l), "\n")...)
		} else {
			wrapped = append(wrapped, l)
		}
	}
	lines = wrapped
	innerH := h - 2
	if h <= 0 {
		innerH = len(lines)
	}
	if len(lines) > innerH {
		lines = lines[len(lines)-innerH:]
	}
	for len(lines) < innerH {
		lines = append(lines, "")
	}
	outerW := innerW + 4
	bd := borderStyle
	var b strings.Builder
	// Top border with embedded title: ┌─ title ───┐
	titleText := " " + title + " "
	tw := lipgloss.Width(titleText)
	if tw > outerW-2 {
		titleText = truncatePlain(titleText, max(0, outerW-2))
		tw = lipgloss.Width(titleText)
	}
	b.WriteString(bd.Render("┌─") + titleStyle.Render(truncatePlain(titleText, max(0, outerW-3))) + bd.Render(strings.Repeat("─", max(0, outerW-3-lipgloss.Width(truncatePlain(titleText, max(0, outerW-3)))))+"┐") + "\n")
	for _, l := range lines {
		b.WriteString(bd.Render("│") + " " + padRight(l, innerW) + " " + bd.Render("│") + "\n")
	}
	b.WriteString(bd.Render("└" + strings.Repeat("─", outerW-2) + "┘"))
	return b.String()
}

// truncatePlain shortens plain (or ANSI-free) text to width cells.
func truncatePlain(s string, width int) string {
	if lipgloss.Width(s) <= width {
		return s
	}
	out := make([]rune, 0, width)
	w := 0
	for _, r := range s {
		rw := lipgloss.Width(string(r))
		if w+rw > width {
			break
		}
		out = append(out, r)
		w += rw
	}
	return string(out)
}

// padRight pads (ANSI-aware) s to width cells, truncating if wider.
func padRight(s string, width int) string {
	w := lipgloss.Width(s)
	if w > width {
		s, _ = truncateANSI(s, width)
		return s
	}
	return s + strings.Repeat(" ", width-w)
}

// kvRow is an aligned label/value line for status panels. The value is
// styled bold; labels are dim and padded to a fixed column.
func kvRow(label, value string) string {
	return labelStyle.Render(fmt.Sprintf("%-10s", label)) + " " + valueStyle.Render(value)
}

// gaugeBar renders a frac-filled block bar via bubbles/progress (solid
// fill in the gaugeFill token, ░ empty track in gaugeEmpty).
func gaugeBar(frac float64, width int) string {
	if width < 1 {
		width = 1
	}
	frac = math.Max(0, math.Min(1, frac))
	bar := progress.New(
		progress.WithWidth(width),
		progress.WithSolidFill(tk.gaugeFill),
		progress.WithoutPercentage(),
	)
	bar.EmptyColor = tk.gaugeEmpty
	return bar.ViewAs(frac)
}

// gauge renders "label ████░░░ pctText" sized to total width. pctText
// defaults to the percentage of frac.
func gauge(label string, frac float64, width int, pctText string) string {
	frac = math.Max(0, math.Min(1, frac))
	if pctText == "" {
		pctText = fmt.Sprintf("%3.0f%%", frac*100)
	}
	prefix := ""
	if label != "" {
		prefix = dimStyle.Render(label) + " "
	}
	barW := width - lipgloss.Width(prefix) - lipgloss.Width(pctText) - 1
	return prefix + gaugeBar(frac, max(1, barW)) + " " + dimStyle.Render(pctText)
}

// sparkline renders samples as block spark cells (▁▂▃▄▅▆▇█), resampled
// to width. Empty/flat data renders a baseline — never fake variation.
func sparkline(samples []float64, width int) string {
	if width < 1 {
		width = 1
	}
	if len(samples) == 0 {
		return dimStyle.Render(strings.Repeat("▁", width))
	}
	minV, maxV := samples[0], samples[0]
	for _, v := range samples {
		minV, maxV = math.Min(minV, v), math.Max(maxV, v)
	}
	blocks := []rune("▁▂▃▄▅▆▇█")
	var b strings.Builder
	for i := 0; i < width; i++ {
		v := samples[i*len(samples)/width]
		lvl := 0
		if maxV > minV {
			lvl = int(math.Round((v - minV) / (maxV - minV) * 7))
		}
		b.WriteRune(blocks[max(0, min(7, lvl))])
	}
	return accentStyle.Render(b.String())
}

// sparkline64 is sparkline for integer samples (byte counts).
func sparkline64(samples []int64, width int) string {
	f := make([]float64, len(samples))
	for i, v := range samples {
		f[i] = float64(v)
	}
	return sparkline(f, width)
}

// selBar renders a full-width selection row: selBg bar with the ▸
// marker already in text. Width is the visible cell width to fill.
func selBar(text string, width int) string {
	if width <= 0 {
		return selStyle.Render(text)
	}
	return selStyle.Width(width).Render(text)
}
