package tui

import "charm.land/bubbles/v2/key"

type sshKeyMap struct {
	TabKeys      key.Binding
	TabActivity  key.Binding
	TabApprovals key.Binding
	TabDoctor    key.Binding
	Filter       key.Binding
	CopyPub      key.Binding
	CopyFP       key.Binding
	Connect      key.Binding
	ActivityMode key.Binding
	Revoke       key.Binding
	ClearAll     key.Binding
	Lock         key.Binding
	Reload       key.Binding
	Sync         key.Binding
	Refresh      key.Binding
	NextPane     key.Binding
	Help         key.Binding
	Back         key.Binding
	Quit         key.Binding
}

func newSSHKeyMap() sshKeyMap {
	return sshKeyMap{
		TabKeys:      key.NewBinding(key.WithKeys("1"), key.WithHelp("1", "keys")),
		TabActivity:  key.NewBinding(key.WithKeys("2"), key.WithHelp("2", "activity")),
		TabApprovals: key.NewBinding(key.WithKeys("3"), key.WithHelp("3", "approvals")),
		TabDoctor:    key.NewBinding(key.WithKeys("4"), key.WithHelp("4", "doctor")),
		Filter:       key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "filter")),
		CopyPub:      key.NewBinding(key.WithKeys("c", "enter"), key.WithHelp("c/enter", "copy pub")),
		CopyFP:       key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "copy fp")),
		Connect:      key.NewBinding(key.WithKeys("o"), key.WithHelp("o", "ssh")),
		ActivityMode: key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "all/deny/fwd")),
		Revoke:       key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "revoke")),
		ClearAll:     key.NewBinding(key.WithKeys("X"), key.WithHelp("X", "clear all")),
		Lock:         key.NewBinding(key.WithKeys("L"), key.WithHelp("L", "lock")),
		Reload:       key.NewBinding(key.WithKeys("R"), key.WithHelp("R", "reload")),
		Sync:         key.NewBinding(key.WithKeys("S"), key.WithHelp("S", "sync cfg")),
		Refresh:      key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "refresh")),
		NextPane:     key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "pane")),
		Help:         key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "help")),
		Back:         key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back")),
		Quit:         key.NewBinding(key.WithKeys("q", "ctrl+c"), key.WithHelp("q", "quit")),
	}
}

func (k sshKeyMap) setTab(t sshTab) sshKeyMap {
	k.Filter.SetEnabled(t == tabKeys || t == tabActivity)
	k.CopyPub.SetEnabled(t == tabKeys)
	k.CopyFP.SetEnabled(t == tabKeys)
	k.Connect.SetEnabled(t == tabKeys)
	k.ActivityMode.SetEnabled(t == tabActivity)
	k.Revoke.SetEnabled(t == tabApprovals)
	k.ClearAll.SetEnabled(t == tabApprovals)
	k.NextPane.SetEnabled(t == tabKeys || t == tabActivity || t == tabDoctor)
	return k
}

// ShortHelp implements help.KeyMap.
func (k sshKeyMap) ShortHelp() []key.Binding {
	out := []key.Binding{k.TabKeys, k.TabActivity, k.TabApprovals, k.TabDoctor}
	if k.Filter.Enabled() {
		out = append(out, k.Filter)
	}
	if k.CopyPub.Enabled() {
		out = append(out, k.CopyPub, k.Connect)
	}
	if k.ActivityMode.Enabled() {
		out = append(out, k.ActivityMode)
	}
	if k.Revoke.Enabled() {
		out = append(out, k.Revoke, k.ClearAll)
	}
	out = append(out, k.Lock, k.Reload, k.Sync, k.Help, k.Quit)
	return out
}

// FullHelp implements help.KeyMap.
func (k sshKeyMap) FullHelp() [][]key.Binding {
	return [][]key.Binding{
		{k.TabKeys, k.TabActivity, k.TabApprovals, k.TabDoctor, k.NextPane},
		{k.CopyPub, k.CopyFP, k.Connect, k.Filter, k.ActivityMode},
		{k.Revoke, k.ClearAll, k.Lock, k.Reload, k.Sync},
		{k.Refresh, k.Help, k.Back, k.Quit},
	}
}
