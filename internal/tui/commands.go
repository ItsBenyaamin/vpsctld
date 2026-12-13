package tui

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"vpscontroller/internal/cmdtmpl"
	"vpscontroller/internal/display"
	"vpscontroller/internal/vault"
)

const (
	cmdList = iota
	cmdName
	cmdBody
	cmdScope
	cmdDelete
)

// commandsState is the Commands page: list plus one editor flow. Scope is
// picked from the same list (Global + profiles), so no second chooser.
type commandsState struct {
	cursor int
	step   int
	input  textinput.Model
	sel    selectState
	err    string

	// Search (/): searching owns the keys and filters live from the input;
	// filter is the query applied with Enter and survives list navigation
	// and editor round-trips until Esc clears it.
	searching bool
	filter    string

	editID     string
	name       string
	body       string
	profileID  string
	profileIDs []string
}

// Command search match fields: t/<text> is title-only, c/<text> is
// command-only, anything else searches both.
const (
	cmdMatchBoth = iota
	cmdMatchTitle
	cmdMatchCommand
)

// cmdQuery is a parsed search string.
type cmdQuery struct {
	text  string
	field int
}

func parseCmdQuery(raw string) cmdQuery {
	raw = strings.TrimSpace(raw)
	field := cmdMatchBoth
	switch {
	case hasPrefixFold(raw, "t/"):
		field, raw = cmdMatchTitle, raw[2:]
	case hasPrefixFold(raw, "c/"):
		field, raw = cmdMatchCommand, raw[2:]
	}
	return cmdQuery{text: strings.ToLower(raw), field: field}
}

// hasPrefixFold is strings.HasPrefix for ASCII case-insensitive prefixes.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func (q cmdQuery) label() string {
	switch q.field {
	case cmdMatchTitle:
		return "title only"
	case cmdMatchCommand:
		return "command only"
	}
	return "title + command"
}

func (q cmdQuery) matches(c vault.Command) bool {
	if q.text == "" {
		return true
	}
	title, body := strings.ToLower(c.Name), strings.ToLower(c.Cmd)
	switch q.field {
	case cmdMatchTitle:
		return strings.Contains(title, q.text)
	case cmdMatchCommand:
		return strings.Contains(body, q.text)
	}
	return strings.Contains(title, q.text) || strings.Contains(body, q.text)
}

// query is the active search text: the live input while the box is open,
// otherwise the applied filter.
func (s commandsState) query() string {
	if s.searching {
		return s.input.Value()
	}
	return s.filter
}

// visible returns the commands matching the active query, in list order.
func (s commandsState) visible(d *vault.Data) []vault.Command {
	all := visibleCommands(d)
	q := parseCmdQuery(s.query())
	if q.text == "" {
		return all
	}
	out := make([]vault.Command, 0, len(all))
	for _, c := range all {
		if q.matches(c) {
			out = append(out, c)
		}
	}
	return out
}

func (s commandsState) view(m *model) string {
	switch s.step {
	case cmdList:
	case cmdName, cmdBody:
		return m.dialogScaled(s.inner())
	default:
		return m.dialog(s.inner())
	}
	d := m.store.Data()
	cmds := s.visible(d)
	var b strings.Builder
	if s.searching || s.filter != "" {
		text, prefix := s.filter, "filter: "
		if s.searching {
			text, prefix = s.input.View(), "search: "
		}
		b.WriteString(prefix + text + "\n")
		matches := "matches"
		if len(cmds) == 1 {
			matches = "match"
		}
		b.WriteString(dimStyle.Render(fmt.Sprintf("%s · %d %s", parseCmdQuery(s.query()).label(), len(cmds), matches)) + "\n\n")
	}
	if len(cmds) == 0 {
		if s.searching || s.filter != "" {
			b.WriteString(dimStyle.Render("(no commands match)") + "\n")
		} else {
			b.WriteString(dimStyle.Render("(no commands — press a to add one)") + "\n")
		}
	}
	innerW := m.panelWidth() - 4
	for i, c := range cmds {
		name := display.Text(c.Name)
		scope := dimStyle.Render(commandScopeLabel(d, c))
		if i == s.cursor {
			if innerW > 0 {
				b.WriteString(selBar("▸ "+name+"  "+commandScopeLabel(d, c), innerW) + "\n")
			} else {
				b.WriteString(selStyle.Render("▸ "+name) + "  " + scope + "\n")
			}
		} else {
			b.WriteString("  " + name + "  " + scope + "\n")
		}
		b.WriteString("  " + dimStyle.Render(clip(display.Text(c.Cmd), 60)) + "\n")
		if args, err := cmdtmpl.Parse(c.Cmd); err == nil && len(args) > 0 {
			b.WriteString("  " + dimStyle.Render("args: "+strings.Join(args, ", ")) + "\n")
		}
	}
	if s.searching {
		b.WriteString("\n" + hintJoin(
			hint("type", "to search"),
			hint("t/", "title only"),
			hint("c/", "command only"),
			hint("Enter", "apply"),
			hint("Esc", "cancel"),
		))
		return panel("commands", strings.TrimSuffix(b.String(), "\n"), m.panelWidth(), 0)
	}
	hints := []string{
		hint("/", "search"),
		hint("a", "add"),
		hint("e", "edit"),
		hint("d", "delete"),
	}
	if s.filter != "" {
		hints = append(hints, hint("Esc", "clear filter"))
	} else {
		hints = append(hints, hint("Esc", "back"))
	}
	b.WriteString("\n" + hintJoin(hints...))
	return panel("commands", strings.TrimSuffix(b.String(), "\n"), m.panelWidth(), 0)
}

func (s commandsState) inner() string {
	var b strings.Builder
	switch s.step {
	case cmdName:
		b.WriteString(titleStyle.Render("command name") + "\n\n" + s.input.View())
	case cmdBody:
		b.WriteString(titleStyle.Render("command") + "\n\n" + s.input.View())
		if args, err := cmdtmpl.Parse(s.input.Value()); err == nil && len(args) > 0 {
			b.WriteString("\n" + dimStyle.Render("args: "+strings.Join(args, ", ")))
		}
	case cmdScope, cmdDelete:
		out := s.sel.inner()
		if s.err != "" {
			out += "\n" + errStyle.Render(s.err)
		}
		return out
	}
	if s.err != "" {
		b.WriteString("\n" + errStyle.Render(s.err))
	}
	b.WriteString("\n\n" + hintJoin(hint("Enter", "next"), hint("Esc", "cancel")))
	return b.String()
}

func (m *model) updateCommands(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	s := &m.commands
	d := m.store.Data()
	if s.step == cmdList && s.searching {
		// The search box owns the keys: every typed rune narrows the list
		// live, so a/e/d cannot be shortcuts here. Esc is handled globally
		// through commandsBack (cancel + clear).
		if km.Type == tea.KeyEnter {
			s.filter = s.input.Value()
			s.searching = false
			s.cursor = 0
			return m, nil
		}
		var cmd tea.Cmd
		s.input, cmd = s.input.Update(km)
		s.cursor = 0
		return m, cmd
	}
	if s.step == cmdList {
		cmds := s.visible(d)
		if s.cursor >= len(cmds) {
			s.cursor = max(0, len(cmds)-1)
		}
		switch km.Type {
		case tea.KeyUp:
			if s.cursor > 0 {
				s.cursor--
			}
		case tea.KeyDown:
			if s.cursor < len(cmds)-1 {
				s.cursor++
			}
		case tea.KeyEnter, tea.KeyRunes:
			key := km.Type
			if key == tea.KeyRunes && len(km.Runes) == 1 {
				switch km.Runes[0] {
				case 'a':
					s.begin("", "", "")
					return m, nil
				case 'e':
					key = tea.KeyEnter
				case 'd':
					if len(cmds) == 0 || s.cursor >= len(cmds) {
						return m, nil
					}
					s.beginDelete(cmds[s.cursor])
					return m, nil
				case '/':
					s.searching = true
					s.input = newInput("search", false)
					s.input.SetValue(s.filter)
					s.input.CursorEnd()
					s.cursor = 0
					return m, nil
				}
			}
			if key == tea.KeyEnter && len(cmds) > 0 && s.cursor < len(cmds) {
				c := cmds[s.cursor]
				s.begin(c.ID, c.Name, c.Cmd)
				s.profileID = c.ProfileID
			}
		}
		return m, nil
	}
	if s.step == cmdScope || s.step == cmdDelete {
		if s.sel.move(km) {
			return m, nil
		}
		if km.Type != tea.KeyEnter {
			return m, nil
		}
		if s.step == cmdDelete {
			s.confirmDelete(m)
			return m, nil
		}
		s.profileID = s.scopeID()
		if err := s.save(m, d); err != nil {
			s.err = err.Error()
			return m, nil
		}
		m.notice = "command saved"
		s.reset()
		return m, nil
	}
	if km.Type == tea.KeyEnter {
		switch s.step {
		case cmdName:
			name := strings.TrimSpace(s.input.Value())
			if name == "" || len(name) > 64 {
				s.err = "name must be 1-64 characters"
				return m, nil
			}
			s.name = name
			s.err = ""
			s.step = cmdBody
			s.input = newInput("command", false)
			s.input.SetValue(s.body)
		case cmdBody:
			body := strings.TrimSpace(s.input.Value())
			if body == "" || len(body) > 4096 {
				s.err = "command must be 1-4096 characters"
				return m, nil
			}
			if _, err := cmdtmpl.Parse(body); err != nil {
				s.err = err.Error()
				return m, nil
			}
			s.body = body
			s.err = ""
			s.openScope(d)
		}
		return m, nil
	}
	var cmd tea.Cmd
	s.input, cmd = s.input.Update(km)
	return m, cmd
}

// commandsBack cancels the search, cancels the editor, or leaves the list.
// A search (open or applied) is the first thing Esc clears — it returns to
// the full list without leaving the page.
func (m *model) commandsBack() bool {
	s := &m.commands
	if s.step == cmdList {
		if s.searching || s.filter != "" {
			s.searching = false
			s.filter = ""
			s.input = newInput("search", false)
			s.cursor = 0
			return true
		}
		return false
	}
	m.commands.reset()
	return true
}

func (s *commandsState) begin(id, name, body string) {
	filter := s.filter
	*s = commandsState{step: cmdName, editID: id, name: name, body: body, input: newInput("name", false), filter: filter}
	s.input.SetValue(name)
}

func (s *commandsState) beginDelete(c vault.Command) {
	s.step = cmdDelete
	s.editID = c.ID
	s.name = c.Name
	s.sel = newSelect("delete command?", "Cancel", "Delete "+display.Text(c.Name))
}

func (s *commandsState) openScope(d *vault.Data) {
	s.sel = newSelect("scope", "Global")
	s.profileIDs = nil
	for _, p := range d.Profiles {
		s.sel.options = append(s.sel.options, "Profile: "+p.Name)
		s.profileIDs = append(s.profileIDs, p.ID)
	}
	if s.profileID != "" {
		for i, p := range d.Profiles {
			if p.ID == s.profileID {
				s.sel.cursor = i + 1
			}
		}
	}
	s.step = cmdScope
}

// scopeID maps the scope cursor to a profile ID ("" for Global).
func (s *commandsState) scopeID() string {
	i := s.sel.cursor - 1
	if i < 0 || i >= len(s.profileIDs) {
		return ""
	}
	return s.profileIDs[i]
}

func (s *commandsState) save(m *model, d *vault.Data) error {
	name, body := strings.TrimSpace(s.name), strings.TrimSpace(s.body)
	if name == "" || len(name) > 64 {
		return fmt.Errorf("name must be 1-64 characters")
	}
	if body == "" || len(body) > 4096 {
		return fmt.Errorf("command must be 1-4096 characters")
	}
	if _, err := cmdtmpl.Parse(body); err != nil {
		return err
	}
	for _, c := range d.Commands {
		if c.Deleted || c.ID == s.editID {
			continue
		}
		if c.ProfileID == s.profileID && strings.EqualFold(c.Name, name) {
			return fmt.Errorf("duplicate command name %q in this scope", name)
		}
	}
	now := nowUTC()
	if s.editID == "" {
		d.Commands = append(d.Commands, vault.Command{
			ID: newCommandID(), Name: name, Cmd: body, ProfileID: s.profileID,
			CreatedAt: now, UpdatedAt: now,
		})
	} else {
		for i := range d.Commands {
			if d.Commands[i].ID == s.editID {
				d.Commands[i].Name = name
				d.Commands[i].Cmd = body
				d.Commands[i].ProfileID = s.profileID
				d.Commands[i].Deleted = false
				d.Commands[i].UpdatedAt = now
				break
			}
		}
	}
	return m.store.Save()
}

func (s *commandsState) confirmDelete(m *model) {
	if s.sel.chosen() == "Cancel" {
		s.reset()
		return
	}
	d := m.store.Data()
	for i := range d.Commands {
		if d.Commands[i].ID != s.editID {
			continue
		}
		d.Commands[i].Deleted = true
		d.Commands[i].UpdatedAt = nowUTC()
	}
	if err := m.store.Save(); err != nil {
		s.err = err.Error()
		return
	}
	m.notice = "command deleted"
	s.reset()
}

// reset returns to the list and clears the editor, keeping the applied search
// filter so a save/delete round-trip lands back on the same narrow list.
func (s *commandsState) reset() {
	filter := s.filter
	*s = commandsState{filter: filter}
}

func commandScopeLabel(d *vault.Data, c vault.Command) string {
	if c.ProfileID == "" {
		return "[global]"
	}
	for _, p := range d.Profiles {
		if p.ID == c.ProfileID {
			return "[" + display.Text(p.Name) + "]"
		}
	}
	return "[missing profile]"
}

// visibleCommands returns non-deleted commands, global first then by name.
func visibleCommands(d *vault.Data) []vault.Command {
	out := make([]vault.Command, 0, len(d.Commands))
	for _, c := range d.Commands {
		if !c.Deleted {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b vault.Command) int {
		if (a.ProfileID == "") != (b.ProfileID == "") {
			if a.ProfileID == "" {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
	})
	return out
}

// availableCommands filters for one profile's Ctrl+P palette.
func availableCommands(d *vault.Data, profileID string) []vault.Command {
	out := make([]vault.Command, 0, len(d.Commands))
	for _, c := range visibleCommands(d) {
		if c.ProfileID == "" || c.ProfileID == profileID {
			out = append(out, c)
		}
	}
	return out
}

func newCommandID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// clip shortens s to n runes for list rows.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
