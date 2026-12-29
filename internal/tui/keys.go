package tui

import "charm.land/bubbles/v2/key"

type keyMap struct {
	Up          key.Binding
	Down        key.Binding
	PageUp      key.Binding
	PageDown    key.Binding
	Home        key.Binding
	End         key.Binding
	Enter       key.Binding
	Back        key.Binding
	Filter      key.Binding
	Refresh     key.Binding
	Help        key.Binding
	Quit        key.Binding
	NextTab     key.Binding
	PrevTab     key.Binding
	PrevGroup   key.Binding
	NextGroup   key.Binding
	PrevPage    key.Binding
	NextPage    key.Binding
	OpenLink    key.Binding
	FilterPanel key.Binding
	Clear       key.Binding
}

func defaultKeys() keyMap {
	return keyMap{
		Up: key.NewBinding(
			key.WithKeys("up", "k"),
			key.WithHelp("k/up", "move up"),
		),
		Down: key.NewBinding(
			key.WithKeys("down", "j"),
			key.WithHelp("j/down", "move down"),
		),
		PageUp: key.NewBinding(
			key.WithKeys("pgup", "ctrl+u"),
			key.WithHelp("pgup", "page up"),
		),
		PageDown: key.NewBinding(
			key.WithKeys("pgdown", "ctrl+d"),
			key.WithHelp("pgdown", "page down"),
		),
		Home: key.NewBinding(
			key.WithKeys("home", "g"),
			key.WithHelp("g/home", "top"),
		),
		End: key.NewBinding(
			key.WithKeys("end", "G"),
			key.WithHelp("G/end", "bottom"),
		),
		Enter: key.NewBinding(
			key.WithKeys("enter"),
			key.WithHelp("enter", "open"),
		),
		Back: key.NewBinding(
			key.WithKeys("esc"),
			key.WithHelp("esc", "back"),
		),
		Filter: key.NewBinding(
			key.WithKeys("/"),
			key.WithHelp("/", "search"),
		),
		Refresh: key.NewBinding(
			key.WithKeys("r"),
			key.WithHelp("r", "refresh"),
		),
		Help: key.NewBinding(
			key.WithKeys("?"),
			key.WithHelp("?", "help"),
		),
		Quit: key.NewBinding(
			key.WithKeys("q", "ctrl+c"),
			key.WithHelp("q", "quit"),
		),
		NextTab: key.NewBinding(
			key.WithKeys("tab"),
			key.WithHelp("tab", "next section"),
		),
		PrevTab: key.NewBinding(
			key.WithKeys("shift+tab", "backtab"),
			key.WithHelp("shift+tab", "previous section"),
		),
		PrevGroup: key.NewBinding(
			key.WithKeys("["),
			key.WithHelp("[", "previous detail group"),
		),
		NextGroup: key.NewBinding(
			key.WithKeys("]"),
			key.WithHelp("]", "next detail group"),
		),
		PrevPage: key.NewBinding(
			key.WithKeys("p"),
			key.WithHelp("p", "previous page"),
		),
		NextPage: key.NewBinding(
			key.WithKeys("n"),
			key.WithHelp("n", "next page"),
		),
		OpenLink: key.NewBinding(
			key.WithKeys("o"),
			key.WithHelp("o", "open link"),
		),
		FilterPanel: key.NewBinding(
			key.WithKeys("f"),
			key.WithHelp("f", "filter panel"),
		),
		Clear: key.NewBinding(
			key.WithKeys("x"),
			key.WithHelp("x", "reset search"),
		),
	}
}

type helpEntry struct {
	key  string
	desc string
}

func (k keyMap) entries() []helpEntry {
	return []helpEntry{
		{k.Up.Help().Key, k.Up.Help().Desc},
		{k.Down.Help().Key, k.Down.Help().Desc},
		{k.PageUp.Help().Key, k.PageUp.Help().Desc},
		{k.PageDown.Help().Key, k.PageDown.Help().Desc},
		{k.Home.Help().Key, k.Home.Help().Desc},
		{k.End.Help().Key, k.End.Help().Desc},
		{k.Enter.Help().Key, k.Enter.Help().Desc},
		{k.Back.Help().Key, k.Back.Help().Desc},
		{k.Filter.Help().Key, k.Filter.Help().Desc},
		{k.Refresh.Help().Key, k.Refresh.Help().Desc},
		{k.NextTab.Help().Key, k.NextTab.Help().Desc},
		{k.PrevTab.Help().Key, k.PrevTab.Help().Desc},
		{k.PrevGroup.Help().Key, k.PrevGroup.Help().Desc},
		{k.NextGroup.Help().Key, k.NextGroup.Help().Desc},
		{k.PrevPage.Help().Key, k.PrevPage.Help().Desc},
		{k.NextPage.Help().Key, k.NextPage.Help().Desc},
		{k.OpenLink.Help().Key, k.OpenLink.Help().Desc},
		{k.FilterPanel.Help().Key, k.FilterPanel.Help().Desc},
		{k.Clear.Help().Key, k.Clear.Help().Desc},
		{k.Help.Help().Key, k.Help.Help().Desc},
		{k.Quit.Help().Key, k.Quit.Help().Desc},
	}
}
