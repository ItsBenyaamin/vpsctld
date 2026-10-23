package tui

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/cmdtmpl"
	"vpscontroller/internal/display"
	"vpscontroller/internal/vault"
)

const (
	rpList = iota
	rpArgs
)

// runPaletteState is the Ctrl+P modal inside a Run session: pick a saved
// command, fill its arguments, then hand the expanded line to the REPL.
type runPaletteState struct {
	step   int
	sel    selectState
	items  []vault.Command
	cmd    vault.Command
	args   []string
	argIdx int
	values map[string]string
	input  textinput.Model
	err    string
}

func (m *model) openRunPalette() {
	if m.view.mode != svRun || m.store == nil {
		return
	}
	p, ok := m.selectedProfile()
	if !ok {
		return
	}
	d := m.store.Data()
	items := availableCommands(d, p.ID)
	labels := make([]string, len(items))
	for i, c := range items {
		labels[i] = commandLabel(d, c)
	}
	m.view.palette = &runPaletteState{
		sel:   newSelect("commands", labels...),
		items: items,
	}
}

func commandLabel(d *vault.Data, c vault.Command) string {
	scope := commandScopeLabel(d, c)
	return display.Text(c.Name) + "  " + scope + "  " + clip(display.Text(c.Cmd), 40)
}

func (m *model) updateRunPalette(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	p := m.view.palette
	if p.step == rpList {
		if len(p.items) == 0 {
			if msg.Type == tea.KeyEnter {
				m.view.palette = nil
			}
			return m, nil
		}
		if p.sel.move(msg) {
			return m, nil
		}
		if msg.Type != tea.KeyEnter {
			return m, nil
		}
		c := p.items[p.sel.cursor]
		args, err := cmdtmpl.Parse(c.Cmd)
		if err != nil {
			p.err = err.Error()
			return m, nil
		}
		if len(args) == 0 {
			return m.finishRunPalette(c, nil)
		}
		p.step = rpArgs
		p.cmd = c
		p.args = args
		p.argIdx = 0
		p.values = map[string]string{}
		p.input = newInput("", false)
		p.err = ""
		return m, nil
	}
	if msg.Type == tea.KeyEnter {
		p.values[p.args[p.argIdx]] = p.input.Value()
		p.argIdx++
		if p.argIdx < len(p.args) {
			p.input.SetValue("")
			return m, nil
		}
		return m.finishRunPalette(p.cmd, p.values)
	}
	var cmd tea.Cmd
	p.input, cmd = p.input.Update(msg)
	return m, cmd
}

func (m *model) finishRunPalette(c vault.Command, values map[string]string) (tea.Model, tea.Cmd) {
	if m.view.busy || m.view.connState == connConnecting {
		m.view.palette.err = "wait for the running command to finish"
		return m, nil
	}
	line, err := cmdtmpl.Expand(c.Cmd, values)
	if err != nil {
		m.view.palette.err = err.Error()
		return m, nil
	}
	m.view.palette = nil
	return m.launchCommand(line, false)
}

func (p *runPaletteState) view(m *model) string {
	if p.step == rpArgs {
		var b strings.Builder
		b.WriteString(titleStyle.Render("commands") + "\n\n")
		name := p.args[p.argIdx]
		b.WriteString("argument " + strconv.Itoa(p.argIdx+1) + "/" + strconv.Itoa(len(p.args)) + ": " + display.Text(name) + "\n\n")
		b.WriteString(p.input.View())
		if p.err != "" {
			b.WriteString("\n\n" + errStyle.Render(p.err))
		}
		b.WriteString("\n\n" + hintJoin(hint("Enter", "next"), hint("Esc", "cancel")))
		return m.dialog(b.String())
	}
	if len(p.items) == 0 {
		out := titleStyle.Render("commands") + "\n\n" +
			dimStyle.Render("(no saved commands for this profile)") + "\n\n" +
			hintJoin(hint("Esc", "back"))
		return m.dialog(out)
	}
	out := p.sel.inner()
	if p.err != "" {
		out += "\n" + errStyle.Render(p.err)
	}
	return m.dialog(out)
}
