package tui

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/list"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/hazcod/enpass-cli/pkg/clipboard"
	"github.com/hazcod/enpass-cli/pkg/enpass"
)

const (
	minTermWidth  = 40
	minTermHeight = 12

	searchBoxHeight     = 3
	wideRowThresholdCol = 90
)

// Options configures the interactive 2-pane TUI.
type Options struct {
	IncludeTrashed  bool
	IncludeArchived bool
	ClipboardClear  time.Duration
	VaultName       string
	OnTrash         func(entryUUID string) error
	OnRestore       func(entryUUID string) error

	// Optional hooks for deterministic tests; nil uses pkg/clipboard and time.Now.
	clipboardWrite         func(text string, sensitive bool) error
	clipboardScheduleClear func(secret string, after time.Duration) error
	nowFunc                func() time.Time
}

// Run launches the interactive 2-pane Enpass terminal UI.
func Run(entries []Entry, opts Options) error {
	m := newModel(entries, opts)
	_, err := tea.NewProgram(m).Run()
	return err
}

type focusPane int

const (
	focusList focusPane = iota
	focusDetail
	focusSearch
)

type statusKind int

const (
	statusKindMuted statusKind = iota
	statusKindOK
	statusKindWarn
	statusKindErr
)

type rect struct {
	x, y, w, h int
}

func (r rect) contains(px, py int) bool {
	return px >= r.x && px < r.x+r.w && py >= r.y && py < r.y+r.h
}

type tickMsg struct {
	gen int
}

type copyResultMsg struct {
	label      string
	osc52      bool
	clearAfter time.Duration
	clearWarn  error
	err        error
}

type trashResultMsg struct {
	uuid  string
	title string
	err   error
}

type restoreResultMsg struct {
	uuid  string
	title string
	err   error
}

type entryItem struct {
	entry Entry
}

func (i entryItem) FilterValue() string { return i.entry.Title }

type entryDelegate struct {
	th      theme
	compact bool // true: 1-line row; false: 2-line row
}

func (d entryDelegate) Height() int {
	if d.compact {
		return 1
	}
	return 2
}

func (d entryDelegate) Spacing() int { return 0 }

func (d entryDelegate) Update(_ tea.Msg, _ *list.Model) tea.Cmd { return nil }

func (d entryDelegate) Render(w io.Writer, m list.Model, index int, item list.Item) {
	it, ok := item.(entryItem)
	if !ok {
		return
	}
	e := it.entry
	rowW := m.Width()
	if rowW < 10 {
		rowW = 10
	}
	selected := index == m.Index()

	title := sanitizeInline(e.Title)
	if title == "" {
		title = "(untitled)"
	}
	subtitle := sanitizeInline(e.Subtitle)
	badgesText, badgesStyled := renderBadges(e, d.th, selected)

	prefix := "  "
	if selected {
		prefix = d.th.rowPointer.Render("▸ ")
	}
	prefixW := 2

	if d.compact {
		// 1-line compact layout: ▸ Title  Subtitle  [badges]
		badgesW := lipgloss.Width(badgesText)
		avail := rowW - prefixW
		if badgesW > 0 {
			avail -= badgesW + 2
		}
		if avail < 6 {
			avail = 6
		}
		titleBudget := avail
		subBudget := 0
		if subtitle != "" && avail >= 22 {
			subBudget = avail * 2 / 5
			if subBudget > 28 {
				subBudget = 28
			}
			titleBudget = avail - subBudget - 2
		}
		truncTitle := ansi.Truncate(title, titleBudget, "…")
		truncSub := ""
		if subBudget > 0 {
			truncSub = ansi.Truncate(subtitle, subBudget, "…")
		}

		titleStyle := d.th.rowTitle
		subStyle := d.th.rowSubtitle
		gapStyle := lipgloss.NewStyle()
		if selected {
			titleStyle = d.th.rowSelectedTitle
			subStyle = d.th.rowSelectedSub
			gapStyle = gapStyle.Background(d.th.rowSelectedBg)
		}

		var line strings.Builder
		line.WriteString(prefix)
		line.WriteString(titleStyle.Render(truncTitle))
		used := prefixW + lipgloss.Width(truncTitle)
		if truncSub != "" {
			line.WriteString(gapStyle.Render("  "))
			line.WriteString(subStyle.Render(truncSub))
			used += 2 + lipgloss.Width(truncSub)
		}
		if badgesW > 0 {
			gap := rowW - used - badgesW
			if gap < 1 {
				gap = 1
			}
			line.WriteString(gapStyle.Render(strings.Repeat(" ", gap)))
			line.WriteString(badgesStyled)
		} else if selected && used < rowW {
			line.WriteString(gapStyle.Render(strings.Repeat(" ", rowW-used)))
		}
		_, _ = fmt.Fprint(w, line.String())
		return
	}

	// 2-line layout for narrow terminals (<90 cols):
	// Line 1: ▸ Title         [badges]
	// Line 2:   Subtitle
	badgesW := lipgloss.Width(badgesText)
	titleBudget := rowW - prefixW
	if badgesW > 0 {
		titleBudget -= badgesW + 1
	}
	if titleBudget < 4 {
		titleBudget = 4
	}
	truncTitle := ansi.Truncate(title, titleBudget, "…")
	titleStyle := d.th.rowTitle
	subStyle := d.th.rowSubtitle
	gapStyle := lipgloss.NewStyle()
	if selected {
		titleStyle = d.th.rowSelectedTitle
		subStyle = d.th.rowSelectedSub
		gapStyle = gapStyle.Background(d.th.rowSelectedBg)
	}

	var l1 strings.Builder
	l1.WriteString(prefix)
	l1.WriteString(titleStyle.Render(truncTitle))
	used1 := prefixW + lipgloss.Width(truncTitle)
	if badgesW > 0 {
		gap := rowW - used1 - badgesW
		if gap < 1 {
			gap = 1
		}
		l1.WriteString(gapStyle.Render(strings.Repeat(" ", gap)))
		l1.WriteString(badgesStyled)
	} else if selected && used1 < rowW {
		l1.WriteString(gapStyle.Render(strings.Repeat(" ", rowW-used1)))
	}

	truncSub := ansi.Truncate(subtitle, max(1, rowW-prefixW), "…")
	l2Pad := rowW - prefixW - lipgloss.Width(truncSub)
	var l2 strings.Builder
	l2.WriteString(gapStyle.Render("  "))
	l2.WriteString(subStyle.Render(truncSub))
	if selected && l2Pad > 0 {
		l2.WriteString(gapStyle.Render(strings.Repeat(" ", l2Pad)))
	}

	_, _ = fmt.Fprintf(w, "%s\n%s", l1.String(), l2.String())
}

func renderBadges(e Entry, th theme, selected bool) (plain, styled string) {
	type badge struct {
		text  string
		style lipgloss.Style
	}
	var bs []badge
	if cat := sanitizeInline(e.Category); cat != "" {
		bs = append(bs, badge{cat, th.badgeCategory})
	}
	if e.HasTOTP() {
		bs = append(bs, badge{"2FA", th.badgeTOTP})
	}
	if e.SSHPublicKey() != "" {
		bs = append(bs, badge{"SSH", th.badgeSSH})
	}
	if e.Trashed {
		bs = append(bs, badge{"TRASH", th.badgeTrashed})
	}
	if len(bs) == 0 {
		return "", ""
	}
	plainParts := make([]string, len(bs))
	styledParts := make([]string, len(bs))
	sep := " "
	if selected {
		sep = lipgloss.NewStyle().Background(th.rowSelectedBg).Render(" ")
	}
	for i, b := range bs {
		plainParts[i] = b.text
		st := b.style
		if selected {
			st = st.Background(th.rowSelectedBg)
		}
		styledParts[i] = st.Render(b.text)
	}
	return strings.Join(plainParts, " "), strings.Join(styledParts, sep)
}

type model struct {
	allEntries []Entry
	visible    []Entry
	opts       Options

	theme  theme
	keys   keyMap

	focus         focusPane
	revealSecrets bool
	lastEntryUUID string

	search textinput.Model
	list   list.Model
	detail viewport.Model
	help   help.Model

	confirmTrash *Entry

	statusText     string
	statusKind     statusKind
	clearDeadline  time.Time
	clearTargetMsg string

	tickActive bool
	tickGen    int

	width      int
	height     int
	compactRow bool

	searchRect rect
	leftRect   rect
	rightRect  rect
}

func newModel(entries []Entry, opts Options) model {
	copied := make([]Entry, len(entries))
	copy(copied, entries)

	isDark := true
	th := newTheme(isDark)

	ti := textinput.New()
	ti.Placeholder = "Type to fuzzy-search entries... (Press / to focus)"
	ti.Prompt = "> "
	ti.SetVirtualCursor(false)
	ti.SetStyles(textinput.DefaultStyles(isDark))

	delegate := entryDelegate{th: th, compact: true}
	l := list.New(nil, delegate, 40, 12)
	l.Styles = list.DefaultStyles(isDark)
	l.SetFilteringEnabled(false)
	l.SetShowTitle(false)
	l.SetShowStatusBar(false)
	l.SetShowPagination(false)
	l.SetShowHelp(false)
	l.DisableQuitKeybindings()
	l.KeyMap.ShowFullHelp.SetEnabled(false)
	l.KeyMap.CloseFullHelp.SetEnabled(false)
	l.KeyMap.Filter.SetEnabled(false)
	l.KeyMap.ClearFilter.SetEnabled(false)

	vp := viewport.New(viewport.WithWidth(40), viewport.WithHeight(12))
	vp.SoftWrap = true
	vp.MouseWheelEnabled = true

	h := help.New()
	h.Styles = help.DefaultStyles(isDark)

	m := model{
		allEntries: copied,
		opts:       opts,
		theme:      th,
		keys:       newKeyMap(opts.OnTrash != nil, opts.OnRestore != nil && opts.IncludeTrashed),
		focus:      focusList,
		search:     ti,
		list:       l,
		detail:     vp,
		help:       h,
		compactRow: true,
		statusText: "Ready — / search • enter/p pass • u user • t totp • s ssh pub • r reveal • ? help",
		statusKind: statusKindMuted,
		width:      80,
		height:     24,
	}
	m.applyFilter(true)
	m.recalculateLayout()
	m.refreshDetail(true)
	return m
}

func (m model) now() time.Time {
	if m.opts.nowFunc != nil {
		return m.opts.nowFunc()
	}
	return time.Now()
}

func (m model) selectedEntry() *Entry {
	it, ok := m.list.SelectedItem().(entryItem)
	if !ok {
		return nil
	}
	e := it.entry
	return &e
}

func (m *model) applyFilter(resetCursor bool) {
	prevIdx := m.list.Index()
	filtered := FilterEntries(m.allEntries, m.search.Value(), m.opts.IncludeTrashed, m.opts.IncludeArchived)
	m.visible = filtered

	items := make([]list.Item, len(filtered))
	for i, e := range filtered {
		items[i] = entryItem{entry: e}
	}
	_ = m.list.SetItems(items)

	if len(filtered) == 0 {
		return
	}
	if resetCursor {
		m.list.Select(0)
		return
	}
	if prevIdx >= len(filtered) {
		prevIdx = len(filtered) - 1
	}
	if prevIdx < 0 {
		prevIdx = 0
	}
	m.list.Select(prevIdx)
}

func (m *model) refreshDetail(resetScroll bool) {
	cur := m.selectedEntry()
	if cur == nil {
		m.lastEntryUUID = ""
		m.detail.SetContent(m.theme.statusMuted.Render("No matching entries."))
		if resetScroll {
			m.detail.GotoTop()
		}
		return
	}

	changedEntry := cur.UUID != m.lastEntryUUID
	m.lastEntryUUID = cur.UUID
	rendered := formatEntryDetail(*cur, m.revealSecrets, m.now(), m.theme, m.detail.Width())
	m.detail.SetContent(rendered)
	if resetScroll || changedEntry {
		m.detail.GotoTop()
	}
}

func (m *model) applyTheme(isDark bool) {
	m.theme = newTheme(isDark)
	m.search.SetStyles(textinput.DefaultStyles(isDark))
	m.list.Styles = list.DefaultStyles(isDark)
	m.list.SetDelegate(entryDelegate{th: m.theme, compact: m.compactRow})
	m.help.Styles = help.DefaultStyles(isDark)
}

func (m *model) recalculateLayout() {
	if m.width < minTermWidth || m.height < minTermHeight {
		return
	}

	m.help.SetWidth(m.width)
	helpH := lipgloss.Height(m.help.View(m.keys))
	if helpH < 1 {
		helpH = 1
	}
	statusH := 1
	bodyH := m.height - searchBoxHeight - statusH - helpH
	if bodyH < 3 {
		bodyH = 3
	}

	leftW := m.width * 2 / 5
	if leftW < 22 {
		leftW = 22
	}
	if leftW > m.width-18 {
		leftW = m.width - 18
	}
	rightW := m.width - leftW

	m.searchRect = rect{x: 0, y: 0, w: m.width, h: searchBoxHeight}
	m.leftRect = rect{x: 0, y: searchBoxHeight, w: leftW, h: bodyH}
	m.rightRect = rect{x: leftW, y: searchBoxHeight, w: rightW, h: bodyH}

	searchInnerW := m.width - 4 // border (2) + pad (2)
	if searchInnerW < 8 {
		searchInnerW = 8
	}
	m.search.SetWidth(searchInnerW)

	compact := m.width >= wideRowThresholdCol
	if compact != m.compactRow {
		m.compactRow = compact
		m.list.SetDelegate(entryDelegate{th: m.theme, compact: m.compactRow})
	}

	listInnerW := leftW - 4
	if listInnerW < 8 {
		listInnerW = 8
	}
	listInnerH := bodyH - 2
	if listInnerH < 1 {
		listInnerH = 1
	}
	m.list.SetSize(listInnerW, listInnerH)

	detailInnerW := rightW - 4
	if detailInnerW < 8 {
		detailInnerW = 8
	}
	detailInnerH := bodyH - 2
	if detailInnerH < 1 {
		detailInnerH = 1
	}
	m.detail.SetWidth(detailInnerW)
	m.detail.SetHeight(detailInnerH)
}

func (m model) needsTick() bool {
	if !m.clearDeadline.IsZero() {
		return true
	}
	if cur := m.selectedEntry(); cur != nil && cur.HasTOTP() {
		return true
	}
	return false
}

func (m *model) ensureTick() tea.Cmd {
	if m.tickActive || !m.needsTick() {
		return nil
	}
	m.tickActive = true
	m.tickGen++
	gen := m.tickGen
	return tea.Every(time.Second, func(_ time.Time) tea.Msg {
		return tickMsg{gen: gen}
	})
}

func (m *model) setFocus(target focusPane) tea.Cmd {
	if m.focus == target {
		return nil
	}
	m.focus = target
	if target == focusSearch {
		return m.search.Focus()
	}
	m.search.Blur()
	return nil
}

func (m *model) setStatus(kind statusKind, msg string) {
	m.statusKind = kind
	m.statusText = sanitizeInline(msg)
}

func shouldUseTeaClipboard(opts Options) bool {
	if opts.clipboardWrite != nil {
		return false
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "openbsd" && runtime.GOOS != "freebsd" && runtime.GOOS != "netbsd" {
		return false
	}
	hasDisplay := os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != ""
	hasRemote := os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CONNECTION") != "" || os.Getenv("TMUX") != ""
	return !hasDisplay && hasRemote
}

func (m *model) copySecretCmd(label, value string, sensitive bool) tea.Cmd {
	if value == "" {
		m.setStatus(statusKindWarn, fmt.Sprintf("No %s available for this entry", label))
		return nil
	}

	if shouldUseTeaClipboard(m.opts) {
		var oscCmd tea.Cmd
		if clipboard.Primary {
			oscCmd = tea.SetPrimaryClipboard(value)
		} else {
			oscCmd = tea.SetClipboard(value)
		}
		return tea.Batch(oscCmd, func() tea.Msg {
			return copyResultMsg{label: label, osc52: true}
		})
	}

	writeFn := m.opts.clipboardWrite
	if writeFn == nil {
		writeFn = func(text string, sens bool) error {
			if sens {
				return clipboard.WriteSensitive(text)
			}
			return clipboard.WriteAll(text)
		}
	}
	schedFn := m.opts.clipboardScheduleClear
	if schedFn == nil {
		schedFn = clipboard.ScheduleClear
	}
	clearAfter := m.opts.ClipboardClear

	return func() tea.Msg {
		if err := writeFn(value, sensitive); err != nil {
			return copyResultMsg{label: label, err: err}
		}
		var clearWarn error
		var scheduled time.Duration
		if sensitive && clearAfter > 0 {
			if err := schedFn(value, clearAfter); err != nil {
				clearWarn = err
			} else {
				scheduled = clearAfter
			}
		}
		return copyResultMsg{
			label:      label,
			clearAfter: scheduled,
			clearWarn:  clearWarn,
		}
	}
}

func trashEntryCmd(uuid, title string, fn func(string) error) tea.Cmd {
	return func() tea.Msg {
		return trashResultMsg{uuid: uuid, title: title, err: fn(uuid)}
	}
}

func restoreEntryCmd(uuid, title string, fn func(string) error) tea.Cmd {
	return func() tea.Msg {
		return restoreResultMsg{uuid: uuid, title: title, err: fn(uuid)}
	}
}

func (m model) Init() tea.Cmd {
	return tea.Batch(tea.RequestBackgroundColor, m.ensureTick())
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.BackgroundColorMsg:
		m.applyTheme(msg.IsDark())
		m.refreshDetail(false)
		return m, nil

	case tea.BlurMsg:
		if m.revealSecrets {
			m.revealSecrets = false
			m.refreshDetail(false)
			m.setStatus(statusKindMuted, "Secrets hidden (window unfocused)")
		}
		return m, nil

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.recalculateLayout()
		m.refreshDetail(false)
		return m, nil

	case tickMsg:
		if msg.gen != m.tickGen {
			return m, nil
		}
		if cur := m.selectedEntry(); cur != nil && cur.HasTOTP() {
			m.refreshDetail(false)
		}
		if !m.clearDeadline.IsZero() {
			rem := int(m.clearDeadline.Sub(m.now()).Round(time.Second).Seconds())
			if rem > 0 {
				m.setStatus(statusKindOK, fmt.Sprintf("%s (clearing clipboard in %ds)", m.clearTargetMsg, rem))
			} else {
				m.clearDeadline = time.Time{}
				m.clearTargetMsg = ""
				m.setStatus(statusKindMuted, "Clipboard cleared")
			}
		}
		if m.needsTick() {
			gen := m.tickGen
			return m, tea.Every(time.Second, func(_ time.Time) tea.Msg {
				return tickMsg{gen: gen}
			})
		}
		m.tickActive = false
		return m, nil

	case copyResultMsg:
		if msg.err != nil {
			m.setStatus(statusKindErr, fmt.Sprintf("Clipboard error: %v", msg.err))
			return m, nil
		}
		if msg.osc52 {
			m.clearDeadline = time.Time{}
			m.clearTargetMsg = ""
			m.setStatus(statusKindOK, fmt.Sprintf("Copied %s via OSC 52", msg.label))
			return m, nil
		}
		if msg.clearWarn != nil {
			m.clearDeadline = time.Time{}
			m.clearTargetMsg = ""
			m.setStatus(statusKindWarn, fmt.Sprintf("Copied %s (auto-clear unavailable: %v)", msg.label, msg.clearWarn))
			return m, nil
		}
		if msg.clearAfter > 0 {
			m.clearDeadline = m.now().Add(msg.clearAfter)
			m.clearTargetMsg = fmt.Sprintf("Copied %s", msg.label)
			m.setStatus(statusKindOK, fmt.Sprintf("Copied %s (auto-clearing in %ds)", msg.label, int(msg.clearAfter.Seconds())))
			return m, m.ensureTick()
		}
		m.clearDeadline = time.Time{}
		m.clearTargetMsg = ""
		m.setStatus(statusKindOK, fmt.Sprintf("Copied %s", msg.label))
		return m, nil

	case trashResultMsg:
		if msg.err != nil {
			m.setStatus(statusKindErr, fmt.Sprintf("Trash failed: %v", msg.err))
			return m, nil
		}
		for i := range m.allEntries {
			if m.allEntries[i].UUID == msg.uuid {
				m.allEntries[i].Trashed = true
				break
			}
		}
		m.setStatus(statusKindWarn, fmt.Sprintf("Moved %q to trash", msg.title))
		m.applyFilter(false)
		m.refreshDetail(true)
		return m, m.ensureTick()

	case restoreResultMsg:
		if msg.err != nil {
			m.setStatus(statusKindErr, fmt.Sprintf("Restore failed: %v", msg.err))
			return m, nil
		}
		for i := range m.allEntries {
			if m.allEntries[i].UUID == msg.uuid {
				m.allEntries[i].Trashed = false
				break
			}
		}
		m.setStatus(statusKindOK, fmt.Sprintf("Restored %q from trash", msg.title))
		m.applyFilter(false)
		m.refreshDetail(true)
		return m, m.ensureTick()

	case tea.KeyPressMsg:
		return m.handleKeyPress(msg)

	case tea.MouseWheelMsg:
		return m.handleMouseWheel(msg)

	case tea.MouseClickMsg:
		return m.handleMouseClick(msg)
	}

	// Non-key, non-mouse messages (cursor blink, etc.).
	if m.focus == focusSearch {
		var cmd tea.Cmd
		m.search, cmd = m.search.Update(msg)
		cmds = append(cmds, cmd)
	}
	var cmd tea.Cmd
	m.list, cmd = m.list.Update(msg)
	cmds = append(cmds, cmd)
	return m, tea.Batch(cmds...)
}

func (m model) handleKeyPress(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		return m, tea.Quit
	}

	if m.confirmTrash != nil {
		switch msg.String() {
		case "y", "Y", "enter":
			target := m.confirmTrash
			m.confirmTrash = nil
			if target != nil && m.opts.OnTrash != nil {
				m.setStatus(statusKindMuted, fmt.Sprintf("Moving %q to trash...", target.Title))
				return m, trashEntryCmd(target.UUID, target.Title, m.opts.OnTrash)
			}
			return m, nil
		case "n", "N", "esc", "q":
			m.confirmTrash = nil
			m.setStatus(statusKindMuted, "Trash cancelled")
			return m, nil
		default:
			return m, nil
		}
	}

	if m.focus == focusSearch {
		switch msg.String() {
		case "esc":
			if m.search.Value() != "" {
				m.search.Reset()
				m.applyFilter(true)
				m.refreshDetail(true)
			}
			cmd := m.setFocus(focusList)
			return m, tea.Batch(cmd, m.ensureTick())
		case "enter", "down", "tab":
			cmd := m.setFocus(focusList)
			return m, cmd
		case "shift+tab":
			cmd := m.setFocus(focusDetail)
			return m, cmd
		}

		prev := m.search.Value()
		var cmd tea.Cmd
		m.search, cmd = m.search.Update(msg)
		if m.search.Value() != prev {
			m.applyFilter(true)
			m.refreshDetail(true)
			return m, tea.Batch(cmd, m.ensureTick())
		}
		return m, cmd
	}

	// focusList or focusDetail:
	cur := m.selectedEntry()

	switch {
	case key.Matches(msg, m.keys.Back):
		if m.search.Value() != "" {
			m.search.Reset()
			m.applyFilter(true)
			m.refreshDetail(true)
			m.setStatus(statusKindMuted, "Search cleared")
			return m, m.ensureTick()
		}
		return m, tea.Quit

	case msg.String() == "q":
		return m, tea.Quit

	case key.Matches(msg, m.keys.Search):
		return m, m.setFocus(focusSearch)

	case key.Matches(msg, m.keys.NextPane):
		return m, m.setFocus(nextFocusPane(m.focus, true))

	case key.Matches(msg, m.keys.PrevPane):
		return m, m.setFocus(nextFocusPane(m.focus, false))

	case key.Matches(msg, m.keys.Help):
		m.help.ShowAll = !m.help.ShowAll
		m.recalculateLayout()
		return m, nil

	case key.Matches(msg, m.keys.Reveal):
		m.revealSecrets = !m.revealSecrets
		m.refreshDetail(false)
		if m.revealSecrets {
			m.setStatus(statusKindWarn, "Secrets revealed (press r to hide)")
		} else {
			m.setStatus(statusKindMuted, "Secrets hidden")
		}
		return m, nil

	case key.Matches(msg, m.keys.CopyUser):
		if cur != nil {
			return m, m.copySecretCmd("username for "+cur.Title, cur.PrimaryUsername(), false)
		}
		return m, nil

	case key.Matches(msg, m.keys.CopyTOTP):
		if cur == nil {
			return m, nil
		}
		sec := cur.TOTPSecret()
		if sec == "" {
			m.setStatus(statusKindWarn, "No TOTP field in this entry")
			return m, nil
		}
		code, err := enpass.ComputeTOTP(sec, m.now())
		if err != nil {
			m.setStatus(statusKindErr, fmt.Sprintf("TOTP error: %v", err))
			return m, nil
		}
		return m, m.copySecretCmd("TOTP for "+cur.Title, code, true)

	case key.Matches(msg, m.keys.CopySSH):
		if cur != nil {
			return m, m.copySecretCmd("SSH public key for "+cur.Title, cur.SSHPublicKey(), false)
		}
		return m, nil

	case key.Matches(msg, m.keys.Trash):
		if cur != nil && m.opts.OnTrash != nil && !cur.Trashed {
			m.confirmTrash = cur
		}
		return m, nil

	case key.Matches(msg, m.keys.Restore):
		if cur != nil && m.opts.OnRestore != nil && cur.Trashed {
			m.setStatus(statusKindMuted, fmt.Sprintf("Restoring %q...", cur.Title))
			return m, restoreEntryCmd(cur.UUID, cur.Title, m.opts.OnRestore)
		}
		return m, nil
	}

	if msg.String() == "p" || (msg.String() == "enter" && m.focus == focusList) {
		if cur != nil {
			return m, m.copySecretCmd("password for "+cur.Title, cur.PrimaryPassword(), true)
		}
		return m, nil
	}

	if m.focus == focusDetail {
		var cmd tea.Cmd
		m.detail, cmd = m.detail.Update(msg)
		return m, cmd
	}

	prevIdx := m.list.Index()
	var cmd tea.Cmd
	m.list, cmd = m.list.Update(msg)
	if m.list.Index() != prevIdx {
		m.refreshDetail(true)
		return m, tea.Batch(cmd, m.ensureTick())
	}
	return m, cmd
}

func (m model) handleMouseWheel(msg tea.MouseWheelMsg) (tea.Model, tea.Cmd) {
	if m.confirmTrash != nil || m.width < minTermWidth || m.height < minTermHeight {
		return m, nil
	}
	mouse := msg.Mouse()
	if m.leftRect.contains(mouse.X, mouse.Y) {
		prevIdx := m.list.Index()
		switch mouse.Button {
		case tea.MouseWheelUp:
			m.list.CursorUp()
		case tea.MouseWheelDown:
			m.list.CursorDown()
		}
		if m.list.Index() != prevIdx {
			m.refreshDetail(true)
			return m, m.ensureTick()
		}
		return m, nil
	}
	if m.rightRect.contains(mouse.X, mouse.Y) {
		var cmd tea.Cmd
		m.detail, cmd = m.detail.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m model) handleMouseClick(msg tea.MouseClickMsg) (tea.Model, tea.Cmd) {
	mouse := msg.Mouse()
	if mouse.Button != tea.MouseLeft {
		return m, nil
	}
	if m.width < minTermWidth || m.height < minTermHeight {
		return m, nil
	}

	if m.confirmTrash != nil {
		base := m.renderBase()
		dialog := m.renderTrashModal()
		comp := m.composeModal(base, dialog)
		hit := comp.Hit(mouse.X, mouse.Y)
		if hit.ID() != "modal" {
			m.confirmTrash = nil
			m.setStatus(statusKindMuted, "Trash cancelled")
		}
		return m, nil
	}

	switch {
	case m.searchRect.contains(mouse.X, mouse.Y):
		return m, m.setFocus(focusSearch)
	case m.rightRect.contains(mouse.X, mouse.Y):
		return m, m.setFocus(focusDetail)
	case m.leftRect.contains(mouse.X, mouse.Y):
		cmd := m.setFocus(focusList)
		itemH := 2
		if m.compactRow {
			itemH = 1
		}
		innerRow := mouse.Y - m.leftRect.y - 1
		if innerRow >= 0 && innerRow < m.leftRect.h-2 {
			targetIdx := m.list.Paginator.Page*m.list.Paginator.PerPage + innerRow/itemH
			if targetIdx >= 0 && targetIdx < len(m.visible) && targetIdx != m.list.Index() {
				m.list.Select(targetIdx)
				m.refreshDetail(true)
				return m, tea.Batch(cmd, m.ensureTick())
			}
		}
		return m, cmd
	}
	return m, nil
}

func nextFocusPane(cur focusPane, forward bool) focusPane {
	if forward {
		switch cur {
		case focusList:
			return focusDetail
		case focusDetail:
			return focusSearch
		default:
			return focusList
		}
	}
	switch cur {
	case focusList:
		return focusSearch
	case focusSearch:
		return focusDetail
	default:
		return focusList
	}
}

func (m model) View() tea.View {
	var content string
	if m.width < minTermWidth || m.height < minTermHeight {
		msg := lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(m.theme.borderActive).
			Padding(0, 1).
			Render(fmt.Sprintf("Terminal too small (%dx%d)\nNeed at least %dx%d", m.width, m.height, minTermWidth, minTermHeight))
		content = lipgloss.Place(max(1, m.width), max(1, m.height), lipgloss.Center, lipgloss.Center, msg)
	} else {
		content = m.renderBase()
		if m.confirmTrash != nil {
			content = m.composeModal(content, m.renderTrashModal()).Render()
		}
	}

	v := tea.NewView(content)
	v.AltScreen = true
	if name := sanitizeInline(m.opts.VaultName); name != "" {
		v.WindowTitle = "enpasscli — " + name
	} else {
		v.WindowTitle = "enpasscli"
	}
	v.MouseMode = tea.MouseModeCellMotion
	v.ReportFocus = true

	if m.focus == focusSearch && m.confirmTrash == nil && m.width >= minTermWidth && m.height >= minTermHeight {
		if c := m.search.Cursor(); c != nil {
			c.X += 2 // left border (1) + horizontal padding (1)
			c.Y += 1 // top border (1)
			v.Cursor = c
		}
	}
	return v
}

func (m model) renderBase() string {
	// Search bar pane.
	searchBorder := m.theme.borderInactive
	searchTitleStyle := m.theme.paneTitleInactive
	if m.focus == focusSearch {
		searchBorder = m.theme.borderActive
		searchTitleStyle = m.theme.paneTitleActive
	}
	searchMeta := fmt.Sprintf("%d / %d", len(m.visible), len(m.allEntries))
	if vn := sanitizeInline(m.opts.VaultName); vn != "" {
		searchMeta = vn + " • " + searchMeta
	}
	searchPane := renderTitledPane(
		"Search", searchMeta, m.search.View(),
		m.searchRect.w, m.searchRect.h,
		searchBorder, searchTitleStyle, m.theme.paneMeta, 1,
	)

	// Left entries pane.
	listBorder := m.theme.borderInactive
	listTitleStyle := m.theme.paneTitleInactive
	if m.focus == focusList {
		listBorder = m.theme.borderActive
		listTitleStyle = m.theme.paneTitleActive
	}
	listTitle := fmt.Sprintf("Entries (%d)", len(m.visible))
	listMeta := ""
	if m.list.Paginator.TotalPages > 1 {
		listMeta = fmt.Sprintf("page %d/%d", m.list.Paginator.Page+1, m.list.Paginator.TotalPages)
	}
	listPane := renderTitledPane(
		listTitle, listMeta, m.list.View(),
		m.leftRect.w, m.leftRect.h,
		listBorder, listTitleStyle, m.theme.paneMeta, 1,
	)

	// Right detail pane.
	detailBorder := m.theme.borderInactive
	detailTitleStyle := m.theme.paneTitleInactive
	if m.focus == focusDetail {
		detailBorder = m.theme.borderActive
		detailTitleStyle = m.theme.paneTitleActive
	}
	detailMeta := ""
	if m.revealSecrets {
		detailMeta = "REVEALED"
	}
	if m.detail.TotalLineCount() > m.detail.VisibleLineCount() {
		pct := fmt.Sprintf("%d%%", int(m.detail.ScrollPercent()*100))
		if detailMeta != "" {
			detailMeta += " • " + pct
		} else {
			detailMeta = pct
		}
	}
	detailPane := renderTitledPane(
		"Details", detailMeta, m.detail.View(),
		m.rightRect.w, m.rightRect.h,
		detailBorder, detailTitleStyle, m.theme.paneMeta, 1,
	)

	body := lipgloss.JoinHorizontal(lipgloss.Top, listPane, detailPane)

	// Status bar (strictly 1 line, truncated to m.width).
	stStyle := m.theme.statusMuted
	switch m.statusKind {
	case statusKindOK:
		stStyle = m.theme.statusOK
	case statusKindWarn:
		stStyle = m.theme.statusWarn
	case statusKindErr:
		stStyle = m.theme.statusErr
	}
	rawStatus := ansi.Truncate(" "+m.statusText, m.width, "…")
	statusLine := stStyle.Render(rawStatus)

	rawHelp := m.help.View(m.keys)
	helpLines := strings.Split(rawHelp, "\n")
	for i := range helpLines {
		if lipgloss.Width(helpLines[i]) > m.width {
			helpLines[i] = ansi.Truncate(helpLines[i], m.width, "…")
		}
	}
	helpLine := strings.Join(helpLines, "\n")

	return lipgloss.JoinVertical(lipgloss.Left, searchPane, body, statusLine, helpLine)
}

func (m model) renderTrashModal() string {
	title := "(entry)"
	if m.confirmTrash != nil {
		if t := sanitizeInline(m.confirmTrash.Title); t != "" {
			title = t
		}
	}
	boxW := min(max(36, m.width-8), 58)
	prompt := lipgloss.JoinVertical(
		lipgloss.Left,
		m.theme.modalTitle.Render("Confirm Trash"),
		"",
		m.theme.modalBody.Render(ansi.Truncate(fmt.Sprintf("Move %q to vault trash?", title), boxW-6, "…")),
		"",
		fmt.Sprintf("%s  %s",
			m.theme.modalDangerKey.Render("[y / enter] Trash"),
			m.theme.modalSafeKey.Render("[n / esc] Cancel"),
		),
	)
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(m.theme.modalBorder).
		Padding(1, 2).
		Width(boxW).
		Render(prompt)
}

func (m model) composeModal(base, dialog string) *lipgloss.Compositor {
	dw, dh := lipgloss.Size(dialog)
	x := max(0, (m.width-dw)/2)
	y := max(0, (m.height-dh)/2)
	return lipgloss.NewCompositor(
		lipgloss.NewLayer(base).ID("base"),
		lipgloss.NewLayer(dialog).ID("modal").X(x).Y(y).Z(1),
	)
}
