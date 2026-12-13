# Design — vpsctl TUI

## World

btop-like operations dashboard in a terminal: titled panels with 1-cell
borders, bright accent headers, dense but aligned rows, gauges/sparklines
only where backed by real measurements (transfer progress, session bytes,
uptime). No ASCII-art hero; the home screen is a dashboard.

## Tokens (adaptive)

Detected via lipgloss color profile / background luminance at startup;
`styles.go` holds two token sets and swaps. Semantic roles, never raw color
names in page code:

- `fg` primary text, `dim` secondary (tinted from fg hue, never plain gray
  on colored surfaces), `accent` primary action/selection, `ok`, `warn`,
  `err` state colors, `border` panel lines, `panelTitle` header text,
  `selBg` selection background, `gaugeFill`/`gaugeEmpty`.
- Dark set: near-black blue-grey bg panes, cyan/teal accents, green ok,
  amber warn, red err (btop-ish). Light set: same hues darkened for
  ≥4.5:1 on white; borders stronger.
- Color-profile floor: degrade gracefully to ANSI 16/256 (lipgloss handles
  downsampling); never assume truecolor.

## Components

- `panel(title, body, width, height)` — titled bordered box; title embedded
  in the top border (btop style), not a separate heading line.
- `gauge(label, frac, width)` — block-char bar (`█`/`░` via lipgloss) with
  percent; frac clamped.
- `sparkline(values, width)` — block spark from real samples (transfer
  throughput); flat/empty data renders a baseline, never fake data.
- `kvRow(label, value)` — aligned label/value rows for status panels.
- Tables: header row in accent, row separators subtle, selected row =
  `selBg` full-width (never color-only indication: also `▸`/bold marker).
- Status bar: full-width inverse strip — left: page/profile, center:
  transient notices, right: key hints + sidebar/quit. Errors never live
  only in the status bar (existing rule: inline error region).

## Layout

- Sidebar (toggle Ctrl+B) becomes a compact nav panel with selection bar;
  hidden state gives content full width (existing behavior).
- Home = dashboard grid: Connection panel (profile, host, protocol mandate,
  last transport), Activity panel (session uptime / bytes when connected),
  Profiles panel (list w/ default marker), Hints panel. Panels collapse
  gracefully at small widths (stack vertically under ~80 cols).
- Session view: framed shell panel with header bar (profile · transport ·
  state · elapsed); output inside panel; input line pinned at panel bottom.
- Boot screen: panel-framed progress, same tokens.

## Rules

- Every state (loading, error, empty, disabled, success) designed, not
  defaulted. Empty profiles page must explain how to enroll.
- Keyboard focus always visible (selection bar + marker, not color alone).
- Motion: none decorative; a spinner only while truly waiting.
- Copy: controls name their action; errors name problem + recovery.
- Small terminals: below ~60×15, panels drop padding, sidebar auto-hides.
