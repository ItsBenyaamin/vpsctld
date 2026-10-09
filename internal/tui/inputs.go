package tui

import (
	"github.com/charmbracelet/bubbles/textinput"
)

// newInput returns a ready textinput; placeholder is the hint, echoPassword
// masks the typed runes.
func newInput(placeholder string, echoPassword bool) textinput.Model {
	ti := textinput.New()
	ti.Placeholder = placeholder
	ti.Prompt = ""
	if echoPassword {
		ti.EchoMode = textinput.EchoPassword
		ti.EchoCharacter = '•'
	}
	ti.Focus()
	return ti
}
