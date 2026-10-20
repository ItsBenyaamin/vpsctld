package tui

import "github.com/charmbracelet/lipgloss"

var (
	titleStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("212"))
	dimStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	errStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	selStyle     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("212"))
	keyStyle     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	cursorStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("212"))
	quitStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	quitSelStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196"))
	labelStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	valueStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	statusStyle  = lipgloss.NewStyle().
			Background(lipgloss.Color("255")).
			Foreground(lipgloss.Color("0")).
			Padding(0, 1)
	sidebarStyle = lipgloss.NewStyle().
			Width(40).
			BorderRight(true).
			BorderStyle(lipgloss.NormalBorder()).
			BorderForeground(lipgloss.Color("240")).
			Padding(0, 1)
	// modalStyle frames select dialogs (dial, Files/Vault/Sync ops,
	// disconnect confirm) as a centered rounded box.
	modalStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("212")).
			Padding(0, 2)
)

// hint renders a key binding: the key in bold white, the description dim.
func hint(keys, desc string) string {
	return keyStyle.Render(keys) + " " + dimStyle.Render(desc)
}
