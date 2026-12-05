package tui

import "charm.land/bubbles/v2/key"

type keyMap struct {
	Search   key.Binding
	CopyPass key.Binding
	CopyUser key.Binding
	CopyTOTP key.Binding
	CopySSH  key.Binding
	Reveal   key.Binding
	Trash    key.Binding
	Restore  key.Binding
	Move     key.Binding
	Page     key.Binding
	TopBot   key.Binding
	NextPane key.Binding
	PrevPane key.Binding
	Help     key.Binding
	Back     key.Binding
	Quit     key.Binding
}

func newKeyMap(allowTrash, allowRestore bool) keyMap {
	km := keyMap{
		Search:   key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "search")),
		CopyPass: key.NewBinding(key.WithKeys("enter", "p"), key.WithHelp("enter/p", "pass")),
		CopyUser: key.NewBinding(key.WithKeys("u"), key.WithHelp("u", "user")),
		CopyTOTP: key.NewBinding(key.WithKeys("t"), key.WithHelp("t", "totp")),
		CopySSH:  key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "ssh pub")),
		Reveal:   key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "reveal")),
		Trash:    key.NewBinding(key.WithKeys("d"), key.WithHelp("d", "trash")),
		Restore:  key.NewBinding(key.WithKeys("R"), key.WithHelp("R", "restore")),
		Move:     key.NewBinding(key.WithKeys("j", "k", "up", "down"), key.WithHelp("j/k", "move")),
		Page:     key.NewBinding(key.WithKeys("pgup", "pgdown", "h", "l"), key.WithHelp("h/l", "page")),
		TopBot:   key.NewBinding(key.WithKeys("g", "G"), key.WithHelp("g/G", "top/end")),
		NextPane: key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "pane")),
		PrevPane: key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "prev pane")),
		Help:     key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "help")),
		Back:     key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "clear/back")),
		Quit:     key.NewBinding(key.WithKeys("q", "ctrl+c"), key.WithHelp("q", "quit")),
	}
	km.Trash.SetEnabled(allowTrash)
	km.Restore.SetEnabled(allowRestore)
	return km
}

// ShortHelp implements help.KeyMap.
func (k keyMap) ShortHelp() []key.Binding {
	out := []key.Binding{
		k.Search, k.CopyPass, k.CopyUser, k.CopyTOTP, k.CopySSH, k.Reveal,
	}
	if k.Trash.Enabled() {
		out = append(out, k.Trash)
	}
	if k.Restore.Enabled() {
		out = append(out, k.Restore)
	}
	out = append(out, k.Help, k.Quit)
	return out
}

// FullHelp implements help.KeyMap.
func (k keyMap) FullHelp() [][]key.Binding {
	actions := []key.Binding{k.CopyPass, k.CopyUser, k.CopyTOTP, k.CopySSH, k.Reveal}
	if k.Trash.Enabled() {
		actions = append(actions, k.Trash)
	}
	if k.Restore.Enabled() {
		actions = append(actions, k.Restore)
	}
	return [][]key.Binding{
		{k.Search, k.NextPane, k.PrevPane, k.Back, k.Quit},
		actions,
		{k.Move, k.Page, k.TopBot, k.Help},
	}
}
