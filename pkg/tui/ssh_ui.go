package tui

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/list"
	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/hazcod/enpass-cli/pkg/clipboard"
	"github.com/hazcod/enpass-cli/pkg/sshagent"
	"golang.org/x/crypto/ssh"
)

const (
	sshHeaderHeight       = 4
	defaultSSHPollPeriod  = 2 * time.Second
	sshFilterBarBoxHeight = 3
)

type sshTab int

const (
	tabKeys sshTab = iota
	tabActivity
	tabApprovals
	tabDoctor
)

type activityFilterMode int

const (
	activityAll activityFilterMode = iota
	activityDenied
	activityForwarded
)

type sshModalKind int

const (
	modalNone sshModalKind = iota
	modalLock
	modalRevokeOne
	modalClearApprovals
	modalSSHPicker
)

// RunSSHUI launches the Bubble Tea v2 SSH Agent monitor and control TUI.
func RunSSHUI(opts SSHUIOptions) error {
	m := newSSHModel(opts)
	_, err := tea.NewProgram(m).Run()
	return err
}

type sshPollTickMsg struct{}

type sshStatusResultMsg struct {
	resp sshagent.ControlResponse
	err  error
}

type sshActionResultMsg struct {
	action string
	resp   sshagent.ControlResponse
	err    error
}

type sshSyncResultMsg struct {
	managedPath string
	count       int
	err         error
}

type sshDoctorResultMsg struct {
	checks []DoctorCheck
}

type sshConfigResultMsg struct {
	content string
	err     error
}

type sshGitSignResultMsg struct {
	key string
}

type sshCopyResultMsg struct {
	label string
	osc52 bool
	err   error
}

type sshExecDoneMsg struct {
	alias string
	err   error
}

type sshModel struct {
	opts  SSHUIOptions
	theme theme
	keys  sshKeyMap

	tab          sshTab
	paneIdx      int // 0 = left/main, 1 = right/detail
	filterActive bool
	activityMode activityFilterMode

	status       sshagent.ControlResponse
	offline      bool
	offlineErr   string
	hasFetched   bool
	pollInFlight bool
	pollPaused   bool
	busyAction   string

	gitSignKey   string
	doctorChecks []DoctorCheck
	sshConfigRaw string

	filter     textinput.Model
	list       list.Model
	detail     viewport.Model
	docView    viewport.Model
	cfgView    viewport.Model
	help       help.Model
	spinner    spinner.Model
	compactRow bool

	modal        sshModalKind
	modalTarget  *sshagent.ApprovalSummary
	pickerItems  []string
	pickerCursor int

	statusText string
	statusKind statusKind

	width  int
	height int

	headerRect rect
	filterRect rect
	leftRect   rect
	rightRect  rect
	tabRects   [4]rect
}

func newSSHModel(opts SSHUIOptions) sshModel {
	isDark := true
	th := newTheme(isDark)

	ti := textinput.New()
	ti.Placeholder = "Filter... (Press / to edit, esc to clear)"
	ti.Prompt = "> "
	ti.SetVirtualCursor(false)
	ti.SetStyles(textinput.DefaultStyles(isDark))

	delegate := sshListDelegate{th: th, compact: true}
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

	docVP := viewport.New(viewport.WithWidth(40), viewport.WithHeight(12))
	docVP.SoftWrap = true
	docVP.MouseWheelEnabled = true

	cfgVP := viewport.New(viewport.WithWidth(40), viewport.WithHeight(12))
	cfgVP.SoftWrap = true
	cfgVP.MouseWheelEnabled = true

	sp := spinner.New(
		spinner.WithSpinner(spinner.Dot),
		spinner.WithStyle(th.paneTitleActive),
	)

	h := help.New()
	h.Styles = help.DefaultStyles(isDark)

	m := sshModel{
		opts:       opts,
		theme:      th,
		keys:       newSSHKeyMap().setTab(tabKeys),
		tab:        tabKeys,
		filter:     ti,
		list:       l,
		detail:     vp,
		docView:    docVP,
		cfgView:    cfgVP,
		help:       h,
		spinner:    sp,
		compactRow: true,
		statusText: "Connecting to SSH agent control socket...",
		statusKind: statusKindMuted,
		width:      100,
		height:     30,
	}
	m.recalculateLayout()
	return m
}

func (m sshModel) pollPeriod() time.Duration {
	return m.opts.PollInterval
}

func (m *sshModel) setStatus(kind statusKind, msg string) {
	m.statusKind = kind
	m.statusText = sanitizeInline(msg)
}

func (m *sshModel) applyTheme(isDark bool) {
	m.theme = newTheme(isDark)
	m.filter.SetStyles(textinput.DefaultStyles(isDark))
	m.list.Styles = list.DefaultStyles(isDark)
	m.list.SetDelegate(sshListDelegate{th: m.theme, compact: m.compactRow})
	m.help.Styles = help.DefaultStyles(isDark)
	m.spinner.Style = m.theme.paneTitleActive
	m.docView.SetContent(formatDoctorChecks(m.doctorChecks, m.theme))
	m.refreshDetail(false)
}

func (m sshModel) showFilterBar() bool {
	return (m.tab == tabKeys || m.tab == tabActivity) && (m.filterActive || m.filter.Value() != "")
}

func (m *sshModel) recalculateLayout() {
	if m.width < minTermWidth || m.height < minTermHeight {
		return
	}

	m.help.SetWidth(m.width)
	filterH := 0
	if m.showFilterBar() {
		filterH = sshFilterBarBoxHeight
	}
	statusH := 1
	maxHelpH := max(1, m.height-sshHeaderHeight-filterH-statusH-3)
	helpH := min(maxHelpH, max(1, lipgloss.Height(m.help.View(m.keys))))
	bodyH := max(3, m.height-sshHeaderHeight-filterH-statusH-helpH)

	m.headerRect = rect{x: 0, y: 0, w: m.width, h: sshHeaderHeight}
	if filterH > 0 {
		m.filterRect = rect{x: 0, y: sshHeaderHeight, w: m.width, h: filterH}
	} else {
		m.filterRect = rect{}
	}

	compact := m.width >= wideRowThresholdCol
	if compact != m.compactRow {
		m.compactRow = compact
		m.list.SetDelegate(sshListDelegate{th: m.theme, compact: m.compactRow})
	}

	bodyY := sshHeaderHeight + filterH
	if m.tab == tabApprovals {
		m.leftRect = rect{x: 0, y: bodyY, w: m.width, h: bodyH}
		m.rightRect = rect{}
		m.list.SetSize(max(8, m.width-4), max(1, bodyH-2))
		return
	}

	var leftW int
	switch m.tab {
	case tabActivity:
		leftW = m.width * 55 / 100
	case tabDoctor:
		leftW = m.width / 2
	default:
		leftW = m.width * 42 / 100
	}
	leftW = max(22, min(m.width-18, leftW))
	rightW := m.width - leftW

	m.leftRect = rect{x: 0, y: bodyY, w: leftW, h: bodyH}
	m.rightRect = rect{x: leftW, y: bodyY, w: rightW, h: bodyH}

	m.filter.SetWidth(max(8, m.width-4))
	m.list.SetSize(max(8, leftW-4), max(1, bodyH-2))
	m.detail.SetWidth(max(8, rightW-4))
	m.detail.SetHeight(max(1, bodyH-2))
	m.docView.SetWidth(max(8, leftW-4))
	m.docView.SetHeight(max(1, bodyH-2))
	m.cfgView.SetWidth(max(8, rightW-4))
	m.cfgView.SetHeight(max(1, bodyH-2))
	m.updateTabRects()
}

func (m sshModel) tabLabels() [4]string {
	return [4]string{
		fmt.Sprintf(" [1] Keys (%d) ", len(m.status.Keys)),
		fmt.Sprintf(" [2] Activity (%d) ", len(m.status.RecentEvents)),
		fmt.Sprintf(" [3] Approvals (%d) ", len(m.status.Approvals)),
		" [4] Doctor & Config ",
	}
}

func (m *sshModel) updateTabRects() {
	labels := m.tabLabels()
	xCur := 2
	for i, lbl := range labels {
		w := lipgloss.Width(lbl)
		m.tabRects[i] = rect{x: xCur, y: 1, w: w, h: 1}
		xCur += w + 1
	}
}

func (m *sshModel) rebuildListItems() {
	var selectedFP, selectedScope string
	switch cur := m.list.SelectedItem().(type) {
	case keyListItem:
		selectedFP = cur.key.Fingerprint
	case approvalListItem:
		selectedFP = cur.approval.Fingerprint
		selectedScope = cur.approval.Scope
	}
	prevIdx := m.list.Index()

	query := strings.ToLower(strings.TrimSpace(m.filter.Value()))
	var items []list.Item

	switch m.tab {
	case tabKeys:
		// Reconstruct public-only LoadedKey slice so BuildBookmarks merges both item URLs and config rules.
		loaded := make([]sshagent.LoadedKey, 0, len(m.status.Keys))
		bmsByFP := make(map[string][]sshagent.SSHBookmark)
		for _, k := range m.status.Keys {
			lk := statusKeyToLoadedKey(k)
			loaded = append(loaded, lk)
		}
		allBookmarks := sshagent.BuildBookmarks(loaded, m.opts.ConfigRules)
		for _, bm := range allBookmarks {
			bmsByFP[bm.Key.Fingerprint] = append(bmsByFP[bm.Key.Fingerprint], bm)
		}

		for _, k := range m.status.Keys {
			bms := bmsByFP[k.Fingerprint]
			var aliases []string
			for _, bm := range bms {
				aliases = append(aliases, bm.Aliases...)
			}
			isGit := m.gitSignKey != "" && k.PublicKey != "" && normalizeAuthorizedKey(k.PublicKey) == m.gitSignKey
			pubPath, permStr := resolvePubFileStatus(m.opts.SSHDir, k.Title, k.Fingerprint)
			it := keyListItem{
				key:        k,
				aliases:    aliases,
				bookmarks:  bms,
				isGitSign:  isGit,
				pubPath:    pubPath,
				pubPermStr: permStr,
			}
			if query == "" || matchesSubstringAll(it.FilterValue(), query) {
				items = append(items, it)
			}
		}

	case tabActivity:
		for i := len(m.status.RecentEvents) - 1; i >= 0; i-- {
			ev := m.status.RecentEvents[i]
			switch m.activityMode {
			case activityDenied:
				if ev.Allowed {
					continue
				}
			case activityForwarded:
				if !ev.Forwarded {
					continue
				}
			}
			it := activityListItem{entry: ev}
			if query == "" || matchesSubstringAll(it.FilterValue(), query) {
				items = append(items, it)
			}
		}

	case tabApprovals:
		for _, ap := range m.status.Approvals {
			items = append(items, approvalListItem{approval: ap})
		}
	}

	_ = m.list.SetItems(items)
	if len(items) == 0 {
		return
	}

	// Preserve selection by stable identity when polling refreshes.
	targetIdx := -1
	if m.tab == tabKeys && selectedFP != "" {
		for i, raw := range items {
			if ki, ok := raw.(keyListItem); ok && ki.key.Fingerprint == selectedFP {
				targetIdx = i
				break
			}
		}
	} else if m.tab == tabApprovals && selectedFP != "" {
		for i, raw := range items {
			if ai, ok := raw.(approvalListItem); ok && ai.approval.Fingerprint == selectedFP && ai.approval.Scope == selectedScope {
				targetIdx = i
				break
			}
		}
	}
	if targetIdx < 0 {
		targetIdx = min(max(0, prevIdx), len(items)-1)
	}
	m.list.Select(targetIdx)
}

func matchesSubstringAll(haystack, query string) bool {
	h := strings.ToLower(haystack)
	for _, tok := range strings.Fields(query) {
		if !strings.Contains(h, tok) {
			return false
		}
	}
	return true
}

func (m *sshModel) refreshDetail(resetScroll bool) {
	switch m.tab {
	case tabKeys:
		it, ok := m.list.SelectedItem().(keyListItem)
		if !ok {
			if m.offline {
				m.detail.SetContent(m.theme.statusErr.Render("SSH agent is offline or unreachable.\n\n") +
					m.theme.statusMuted.Render("Open [4] Doctor & Config to inspect socket/service diagnostics,\nor start the agent with: enpasscli ssh-agent"))
			} else if m.status.Locked {
				m.detail.SetContent(m.theme.statusWarn.Render("SSH agent is locked.\n\n") +
					m.theme.statusMuted.Render("Press R to reload and unlock keys (prompts Touch ID / passphrase if configured)."))
			} else {
				m.detail.SetContent(m.theme.statusMuted.Render("No SSH keys loaded."))
			}
		} else {
			m.detail.SetContent(formatKeyDetail(it, m.status.Approvals, m.status.RecentEvents, m.theme))
		}
		if resetScroll {
			m.detail.GotoTop()
		}

	case tabActivity:
		it, ok := m.list.SelectedItem().(activityListItem)
		if !ok {
			m.detail.SetContent(m.theme.statusMuted.Render("No signing activity recorded yet."))
		} else {
			m.detail.SetContent(formatActivityDetail(it.entry, m.theme))
		}
		if resetScroll {
			m.detail.GotoTop()
		}
	}
}

func (m *sshModel) switchTab(t sshTab) tea.Cmd {
	if m.tab == t {
		return nil
	}
	m.tab = t
	m.paneIdx = 0
	m.filterActive = false
	m.filter.Blur()
	m.keys = newSSHKeyMap().setTab(t)
	m.recalculateLayout()
	m.rebuildListItems()
	m.refreshDetail(true)
	return nil
}

func (m sshModel) fetchStatusCmd() tea.Cmd {
	fn := m.opts.FetchStatus
	if fn == nil {
		return nil
	}
	return func() tea.Msg {
		resp, err := fn()
		return sshStatusResultMsg{resp: resp, err: err}
	}
}

func (m sshModel) sendActionCmd(action string, req sshagent.ControlRequest) tea.Cmd {
	fn := m.opts.SendAction
	if fn == nil {
		return nil
	}
	return func() tea.Msg {
		resp, err := fn(req)
		return sshActionResultMsg{action: action, resp: resp, err: err}
	}
}

func (m sshModel) fetchDoctorCmd() tea.Cmd {
	fn := m.opts.RunDoctor
	if fn == nil {
		return nil
	}
	return func() tea.Msg {
		return sshDoctorResultMsg{checks: fn()}
	}
}

func (m sshModel) fetchConfigCmd() tea.Cmd {
	fn := m.opts.ReadSSHConfig
	if fn == nil {
		return nil
	}
	return func() tea.Msg {
		raw, err := fn()
		return sshConfigResultMsg{content: raw, err: err}
	}
}

func (m sshModel) fetchGitSignCmd() tea.Cmd {
	fn := m.opts.ReadGitSignKey
	if fn == nil {
		return nil
	}
	return func() tea.Msg {
		return sshGitSignResultMsg{key: normalizeAuthorizedKey(fn())}
	}
}

func (m sshModel) syncConfigCmd() tea.Cmd {
	fn := m.opts.SyncConfig
	resp := m.status
	if fn == nil {
		return nil
	}
	return func() tea.Msg {
		p, count, err := fn(resp)
		return sshSyncResultMsg{managedPath: p, count: count, err: err}
	}
}

func (m sshModel) schedulePollTick() tea.Cmd {
	period := m.pollPeriod()
	if period <= 0 || m.pollPaused {
		return nil
	}
	return tea.Tick(period, func(_ time.Time) tea.Msg {
		return sshPollTickMsg{}
	})
}

func (m *sshModel) copyPublicTextCmd(label, value string) tea.Cmd {
	if value == "" {
		m.setStatus(statusKindWarn, fmt.Sprintf("No %s available", label))
		return nil
	}
	if m.opts.clipboardWrite == nil && isHeadlessOSC52Only() {
		return tea.Batch(tea.SetClipboard(value), func() tea.Msg {
			return sshCopyResultMsg{label: label, osc52: true}
		})
	}
	writeFn := m.opts.clipboardWrite
	if writeFn == nil {
		writeFn = clipboard.WriteAll
	}
	return func() tea.Msg {
		return sshCopyResultMsg{label: label, err: writeFn(value)}
	}
}

func isHeadlessOSC52Only() bool {
	if runtime.GOOS != "linux" && runtime.GOOS != "openbsd" && runtime.GOOS != "freebsd" && runtime.GOOS != "netbsd" {
		return false
	}
	hasDisplay := os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != ""
	hasRemote := os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CONNECTION") != "" || os.Getenv("TMUX") != ""
	return !hasDisplay && hasRemote
}

func (m sshModel) Init() tea.Cmd {
	return tea.Batch(
		tea.RequestBackgroundColor,
		m.spinner.Tick,
		m.fetchStatusCmd(),
		m.fetchDoctorCmd(),
		m.fetchConfigCmd(),
		m.fetchGitSignCmd(),
	)
}

func (m sshModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.BackgroundColorMsg:
		m.applyTheme(msg.IsDark())
		return m, nil

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.recalculateLayout()
		return m, nil

	case spinner.TickMsg:
		if m.busyAction != "" {
			var cmd tea.Cmd
			m.spinner, cmd = m.spinner.Update(msg)
			return m, cmd
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case sshPollTickMsg:
		if m.pollPaused || m.pollInFlight {
			return m, nil
		}
		m.pollInFlight = true
		return m, m.fetchStatusCmd()

	case sshStatusResultMsg:
		m.pollInFlight = false
		first := !m.hasFetched
		m.hasFetched = true
		if msg.err != nil {
			m.offline = true
			m.offlineErr = sanitizeInline(msg.err.Error())
			if first {
				m.setStatus(statusKindErr, "SSH agent unreachable: "+m.offlineErr)
			}
		} else if !msg.resp.OK {
			m.offline = true
			m.offlineErr = sanitizeInline(msg.resp.Error)
			if first {
				m.setStatus(statusKindErr, "Agent error: "+m.offlineErr)
			}
		} else {
			m.offline = false
			m.offlineErr = ""
			m.status = msg.resp
			if first {
				m.setStatus(statusKindMuted, "Connected to SSH agent control endpoint")
			}
		}
		m.rebuildListItems()
		m.refreshDetail(false)
		m.updateTabRects()
		return m, m.schedulePollTick()

	case sshActionResultMsg:
		m.busyAction = ""
		if msg.err != nil {
			m.setStatus(statusKindErr, fmt.Sprintf("%s failed: %v", msg.action, msg.err))
			return m, m.fetchDoctorCmd()
		}
		if !msg.resp.OK {
			m.setStatus(statusKindErr, fmt.Sprintf("%s failed: %s", msg.action, msg.resp.Error))
			return m, m.fetchDoctorCmd()
		}
		m.offline = false
		m.offlineErr = ""
		m.status = msg.resp
		m.rebuildListItems()
		m.refreshDetail(false)
		m.updateTabRects()
		switch msg.action {
		case "lock":
			m.setStatus(statusKindWarn, "SSH agent locked; keys & cached approvals cleared")
		case "reload":
			m.setStatus(statusKindOK, fmt.Sprintf("Reloaded SSH agent (%d key(s))", msg.resp.KeyCount))
		case "revoke-approval":
			m.setStatus(statusKindOK, "Revoked cached approval")
		case "clear-approvals":
			m.setStatus(statusKindOK, "Cleared all cached approvals")
		}
		return m, tea.Batch(m.fetchDoctorCmd(), m.fetchConfigCmd())

	case sshSyncResultMsg:
		m.busyAction = ""
		if msg.err != nil {
			m.setStatus(statusKindErr, fmt.Sprintf("Sync failed: %v", msg.err))
			return m, nil
		}
		m.setStatus(statusKindOK, fmt.Sprintf("Synced %d key(s) to %s", msg.count, msg.managedPath))
		m.rebuildListItems()
		m.refreshDetail(false)
		return m, tea.Batch(m.fetchConfigCmd(), m.fetchDoctorCmd())

	case sshDoctorResultMsg:
		m.doctorChecks = msg.checks
		m.docView.SetContent(formatDoctorChecks(m.doctorChecks, m.theme))
		return m, nil

	case sshConfigResultMsg:
		if msg.err != nil {
			m.sshConfigRaw = ""
			m.cfgView.SetContent(m.theme.statusMuted.Render("No managed SSH config found yet.\nPress S to run ssh-sync-config."))
		} else {
			m.sshConfigRaw = sanitizeMultiline(msg.content)
			if strings.TrimSpace(m.sshConfigRaw) == "" {
				m.cfgView.SetContent(m.theme.statusMuted.Render("(empty ~/.ssh/enpass/config)"))
			} else {
				m.cfgView.SetContent(m.theme.fieldValue.Render(m.sshConfigRaw))
			}
		}
		return m, nil

	case sshGitSignResultMsg:
		if msg.key != m.gitSignKey {
			m.gitSignKey = msg.key
			m.rebuildListItems()
			m.refreshDetail(false)
		}
		return m, nil

	case sshCopyResultMsg:
		if msg.err != nil {
			m.setStatus(statusKindErr, fmt.Sprintf("Clipboard error: %v", msg.err))
		} else if msg.osc52 {
			m.setStatus(statusKindOK, fmt.Sprintf("Copied %s via OSC 52", msg.label))
		} else {
			m.setStatus(statusKindOK, fmt.Sprintf("Copied %s", msg.label))
		}
		return m, nil

	case sshExecDoneMsg:
		m.pollPaused = false
		if msg.err != nil {
			m.setStatus(statusKindWarn, fmt.Sprintf("ssh %s exited: %v", msg.alias, msg.err))
		} else {
			m.setStatus(statusKindMuted, fmt.Sprintf("SSH session to %s closed", msg.alias))
		}
		m.pollInFlight = true
		return m, tea.Batch(m.fetchStatusCmd(), m.fetchDoctorCmd())

	case tea.KeyPressMsg:
		return m.handleKeyPress(msg)

	case tea.MouseWheelMsg:
		return m.handleMouseWheel(msg)

	case tea.MouseClickMsg:
		return m.handleMouseClick(msg)
	}

	var cmds []tea.Cmd
	if m.filterActive {
		var cmd tea.Cmd
		m.filter, cmd = m.filter.Update(msg)
		cmds = append(cmds, cmd)
	}
	var cmd tea.Cmd
	m.list, cmd = m.list.Update(msg)
	cmds = append(cmds, cmd)
	return m, tea.Batch(cmds...)
}

func (m sshModel) handleKeyPress(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		return m, tea.Quit
	}

	if m.modal != modalNone {
		return m.handleModalKey(msg)
	}

	if m.filterActive {
		switch msg.String() {
		case "esc":
			if m.filter.Value() != "" {
				m.filter.Reset()
				m.rebuildListItems()
				m.refreshDetail(true)
			}
			m.filterActive = false
			m.filter.Blur()
			m.recalculateLayout()
			return m, nil
		case "enter", "down":
			m.filterActive = false
			m.filter.Blur()
			m.recalculateLayout()
			return m, nil
		}
		prev := m.filter.Value()
		var cmd tea.Cmd
		m.filter, cmd = m.filter.Update(msg)
		if m.filter.Value() != prev {
			m.rebuildListItems()
			m.refreshDetail(true)
		}
		return m, cmd
	}

	switch {
	case key.Matches(msg, m.keys.Back):
		if m.filter.Value() != "" {
			m.filter.Reset()
			m.recalculateLayout()
			m.rebuildListItems()
			m.refreshDetail(true)
			m.setStatus(statusKindMuted, "Filter cleared")
			return m, nil
		}
		return m, tea.Quit

	case msg.String() == "q":
		return m, tea.Quit

	case key.Matches(msg, m.keys.TabKeys):
		return m, m.switchTab(tabKeys)
	case key.Matches(msg, m.keys.TabActivity):
		return m, m.switchTab(tabActivity)
	case key.Matches(msg, m.keys.TabApprovals):
		return m, m.switchTab(tabApprovals)
	case key.Matches(msg, m.keys.TabDoctor):
		return m, m.switchTab(tabDoctor)

	case key.Matches(msg, m.keys.Help):
		m.help.ShowAll = !m.help.ShowAll
		m.recalculateLayout()
		return m, nil

	case key.Matches(msg, m.keys.Filter):
		if m.tab == tabKeys || m.tab == tabActivity {
			m.filterActive = true
			m.recalculateLayout()
			return m, m.filter.Focus()
		}
		return m, nil

	case key.Matches(msg, m.keys.NextPane):
		if m.tab == tabKeys || m.tab == tabActivity || m.tab == tabDoctor {
			m.paneIdx = 1 - m.paneIdx
		}
		return m, nil

	case key.Matches(msg, m.keys.Refresh):
		if m.busyAction == "" {
			m.pollInFlight = true
			return m, tea.Batch(m.fetchStatusCmd(), m.fetchDoctorCmd(), m.fetchConfigCmd(), m.fetchGitSignCmd())
		}
		return m, nil

	case key.Matches(msg, m.keys.Lock):
		if m.busyAction == "" && !m.offline && !m.status.Locked {
			m.modal = modalLock
		}
		return m, nil

	case key.Matches(msg, m.keys.Reload):
		if m.busyAction == "" {
			m.busyAction = "reloading"
			m.setStatus(statusKindWarn, "Reloading / unlocking SSH agent...")
			return m, tea.Batch(m.spinner.Tick, m.sendActionCmd("reload", sshagent.ControlRequest{Action: "reload"}))
		}
		return m, nil

	case key.Matches(msg, m.keys.Sync):
		if m.busyAction == "" && m.opts.SyncConfig != nil {
			m.busyAction = "syncing"
			m.setStatus(statusKindMuted, "Syncing ~/.ssh/enpass/config...")
			return m, tea.Batch(m.spinner.Tick, m.syncConfigCmd())
		}
		return m, nil
	}

	// Tab-specific actions:
	switch m.tab {
	case tabKeys:
		it, hasKey := m.list.SelectedItem().(keyListItem)
		if key.Matches(msg, m.keys.CopyPub) {
			if hasKey {
				pubLine := strings.TrimSpace(it.key.PublicKey)
				if pubLine != "" && it.key.Comment != "" {
					pubLine += " " + sanitizeInline(it.key.Comment)
				}
				return m, m.copyPublicTextCmd("public key for "+it.key.Title, pubLine)
			}
			return m, nil
		}
		if key.Matches(msg, m.keys.CopyFP) {
			if hasKey {
				return m, m.copyPublicTextCmd("fingerprint for "+it.key.Title, it.key.Fingerprint)
			}
			return m, nil
		}
		if key.Matches(msg, m.keys.Connect) {
			if !hasKey {
				return m, nil
			}
			aliases := connectableAliases(it.bookmarks)
			switch len(aliases) {
			case 0:
				m.setStatus(statusKindWarn, "No direct (non-wildcard) host bookmark for this key")
				return m, nil
			case 1:
				return m.startSSHConnect(aliases[0])
			default:
				m.pickerItems = aliases
				m.pickerCursor = 0
				m.modal = modalSSHPicker
				return m, nil
			}
		}

	case tabActivity:
		if key.Matches(msg, m.keys.ActivityMode) {
			m.activityMode = (m.activityMode + 1) % 3
			m.rebuildListItems()
			m.refreshDetail(true)
			return m, nil
		}

	case tabApprovals:
		if key.Matches(msg, m.keys.Revoke) && m.busyAction == "" {
			if it, ok := m.list.SelectedItem().(approvalListItem); ok {
				ap := it.approval
				m.modalTarget = &ap
				m.modal = modalRevokeOne
			}
			return m, nil
		}
		if key.Matches(msg, m.keys.ClearAll) && m.busyAction == "" && len(m.status.Approvals) > 0 {
			m.modal = modalClearApprovals
			return m, nil
		}

	case tabDoctor:
		var cmd tea.Cmd
		if m.paneIdx == 0 {
			m.docView, cmd = m.docView.Update(msg)
		} else {
			m.cfgView, cmd = m.cfgView.Update(msg)
		}
		return m, cmd
	}

	if m.paneIdx == 1 && (m.tab == tabKeys || m.tab == tabActivity) {
		var cmd tea.Cmd
		m.detail, cmd = m.detail.Update(msg)
		return m, cmd
	}

	prevIdx := m.list.Index()
	var cmd tea.Cmd
	m.list, cmd = m.list.Update(msg)
	if m.list.Index() != prevIdx {
		m.refreshDetail(true)
	}
	return m, cmd
}

func (m sshModel) handleModalKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.modal == modalSSHPicker {
		switch msg.String() {
		case "esc", "q":
			m.modal = modalNone
			m.pickerItems = nil
			return m, nil
		case "up", "k":
			if m.pickerCursor > 0 {
				m.pickerCursor--
			}
			return m, nil
		case "down", "j":
			if m.pickerCursor+1 < len(m.pickerItems) {
				m.pickerCursor++
			}
			return m, nil
		case "enter":
			if m.pickerCursor >= 0 && m.pickerCursor < len(m.pickerItems) {
				alias := m.pickerItems[m.pickerCursor]
				m.modal = modalNone
				m.pickerItems = nil
				return m.startSSHConnect(alias)
			}
			m.modal = modalNone
			return m, nil
		default:
			if len(msg.String()) == 1 && msg.String()[0] >= '1' && msg.String()[0] <= '9' {
				idx := int(msg.String()[0] - '1')
				if idx < len(m.pickerItems) {
					alias := m.pickerItems[idx]
					m.modal = modalNone
					m.pickerItems = nil
					return m.startSSHConnect(alias)
				}
			}
		}
		return m, nil
	}

	switch msg.String() {
	case "y", "Y", "enter":
		kind := m.modal
		target := m.modalTarget
		m.modal = modalNone
		m.modalTarget = nil
		switch kind {
		case modalLock:
			m.busyAction = "locking"
			m.setStatus(statusKindMuted, "Locking SSH agent...")
			return m, tea.Batch(m.spinner.Tick, m.sendActionCmd("lock", sshagent.ControlRequest{Action: "lock"}))
		case modalRevokeOne:
			if target != nil {
				m.busyAction = "revoking"
				return m, tea.Batch(m.spinner.Tick, m.sendActionCmd("revoke-approval", sshagent.ControlRequest{
					Action:      "revoke-approval",
					Fingerprint: target.Fingerprint,
					Scope:       target.Scope,
				}))
			}
		case modalClearApprovals:
			m.busyAction = "revoking"
			return m, tea.Batch(m.spinner.Tick, m.sendActionCmd("clear-approvals", sshagent.ControlRequest{Action: "clear-approvals"}))
		}
	case "n", "N", "esc", "q":
		m.modal = modalNone
		m.modalTarget = nil
		m.setStatus(statusKindMuted, "Cancelled")
	}
	return m, nil
}

func (m sshModel) startSSHConnect(alias string) (sshModel, tea.Cmd) {
	if !isConnectableAlias(alias) {
		m.setStatus(statusKindErr, fmt.Sprintf("Refusing unsafe SSH alias %q", alias))
		return m, nil
	}
	var cmd *exec.Cmd
	var err error
	if m.opts.sshExecCmd != nil {
		cmd, err = m.opts.sshExecCmd(alias)
	} else {
		sshBin, lerr := exec.LookPath("ssh")
		if lerr != nil {
			m.setStatus(statusKindErr, "ssh binary not found in PATH")
			return m, nil
		}
		cmd = exec.Command(sshBin, "--", alias)
		if runtime.GOOS != "windows" && m.opts.SocketPath != "" {
			cmd.Env = setEnvVar(os.Environ(), "SSH_AUTH_SOCK", m.opts.SocketPath)
		}
	}
	if err != nil {
		m.setStatus(statusKindErr, fmt.Sprintf("SSH launch failed: %v", err))
		return m, nil
	}
	m.pollPaused = true
	return m, tea.ExecProcess(cmd, func(err error) tea.Msg {
		return sshExecDoneMsg{alias: alias, err: err}
	})
}

func (m sshModel) handleMouseWheel(msg tea.MouseWheelMsg) (tea.Model, tea.Cmd) {
	if m.modal != modalNone || m.width < minTermWidth || m.height < minTermHeight {
		return m, nil
	}
	mouse := msg.Mouse()
	if m.tab == tabDoctor {
		var cmd tea.Cmd
		if m.leftRect.contains(mouse.X, mouse.Y) {
			m.docView, cmd = m.docView.Update(msg)
			return m, cmd
		}
		if m.rightRect.contains(mouse.X, mouse.Y) {
			m.cfgView, cmd = m.cfgView.Update(msg)
			return m, cmd
		}
		return m, nil
	}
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

func (m sshModel) handleMouseClick(msg tea.MouseClickMsg) (tea.Model, tea.Cmd) {
	mouse := msg.Mouse()
	if mouse.Button != tea.MouseLeft || m.width < minTermWidth || m.height < minTermHeight {
		return m, nil
	}
	if m.modal != modalNone {
		base := m.renderBase()
		comp := m.composeSSHModal(base, m.renderModal())
		if comp.Hit(mouse.X, mouse.Y).ID() != "modal" {
			m.modal = modalNone
			m.modalTarget = nil
			m.pickerItems = nil
		}
		return m, nil
	}
	for i := 0; i < 4; i++ {
		if m.tabRects[i].contains(mouse.X, mouse.Y) {
			return m, m.switchTab(sshTab(i))
		}
	}
	if m.leftRect.contains(mouse.X, mouse.Y) {
		m.paneIdx = 0
		m.filterActive = false
		m.filter.Blur()
		if m.tab != tabDoctor {
			itemH := 2
			if m.compactRow && m.tab != tabActivity {
				itemH = 1
			}
			if m.tab == tabActivity {
				itemH = 1
			}
			innerRow := mouse.Y - m.leftRect.y - 1
			if innerRow >= 0 && innerRow < m.leftRect.h-2 && m.list.Paginator.PerPage > 0 {
				idx := m.list.Paginator.Page*m.list.Paginator.PerPage + innerRow/itemH
				if idx >= 0 && idx < len(m.list.Items()) {
					m.list.Select(idx)
					m.refreshDetail(true)
				}
			}
		}
		return m, nil
	}
	if m.rightRect.contains(mouse.X, mouse.Y) {
		m.paneIdx = 1
		m.filterActive = false
		m.filter.Blur()
		return m, nil
	}
	return m, nil
}

func (m sshModel) View() tea.View {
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
		if m.modal != modalNone {
			content = m.composeSSHModal(content, m.renderModal()).Render()
		}
	}

	v := tea.NewView(content)
	v.AltScreen = true
	v.WindowTitle = "enpasscli ssh-ui"
	v.MouseMode = tea.MouseModeCellMotion
	v.ReportFocus = true

	if m.filterActive && m.modal == modalNone && m.width >= minTermWidth && m.height >= minTermHeight {
		if c := m.filter.Cursor(); c != nil {
			c.X += 2
			c.Y += sshHeaderHeight + 1
			v.Cursor = c
		}
	}
	return v
}

func (m sshModel) computeHeader(innerW int) (badge string, badgeStyle lipgloss.Style, line1, line2 string) {
	switch {
	case m.offline:
		badge = "OFFLINE"
		badgeStyle = m.theme.statusErr
	case m.status.Locked:
		badge = fmt.Sprintf("LOCKED • %d key(s)", m.status.KeyCount)
		badgeStyle = m.theme.statusWarn
	default:
		badge = fmt.Sprintf("UNLOCKED • %d key(s)", m.status.KeyCount)
		badgeStyle = m.theme.statusOK
	}

	labels := m.tabLabels()
	var tabParts []string
	for i, lbl := range labels {
		if sshTab(i) == m.tab {
			tabParts = append(tabParts, m.theme.rowSelectedTitle.Render(lbl))
		} else {
			tabParts = append(tabParts, m.theme.paneMeta.Render(lbl))
		}
	}
	line1 = strings.Join(tabParts, " ")
	if m.busyAction != "" {
		spin := m.spinner.View() + " " + m.busyAction
		gap := max(1, innerW-lipgloss.Width(line1)-lipgloss.Width(spin))
		line1 += strings.Repeat(" ", gap) + spin
	}
	line1 = ansi.Truncate(line1, innerW, "…")

	if m.offline {
		sockInfo := "socket: " + sanitizeInline(m.opts.SocketPath)
		if m.opts.ControlPath != "" {
			sockInfo += " • ctl: " + sanitizeInline(m.opts.ControlPath)
		}
		if m.offlineErr != "" {
			sockInfo += " (" + m.offlineErr + ")"
		}
		line2 = m.theme.statusErr.Render(ansi.Truncate(sockInfo, innerW, "…"))
	} else {
		autoLock := sanitizeInline(m.status.AutoLock)
		if m.status.AutoLockIn > 0 {
			autoLock = fmt.Sprintf("%s (%s left)", autoLock, (time.Duration(m.status.AutoLockIn) * time.Second).String())
		}
		meta := fmt.Sprintf("approval: %s • auto-lock: %s • uptime: %s • sock: %s",
			sanitizeInline(string(m.status.ApprovalMode)),
			autoLock,
			sanitizeInline(m.status.Uptime),
			sanitizeInline(m.opts.SocketPath),
		)
		line2 = m.theme.statusMuted.Render(ansi.Truncate(meta, innerW, "…"))
	}
	return badge, badgeStyle, line1, line2
}

func (m sshModel) renderBase() string {
	badge, badgeStyle, line1, line2 := m.computeHeader(max(10, m.width-4))
	headerPane := renderTitledPane(
		"enpasscli ssh-ui", badge, line1+"\n"+line2,
		m.headerRect.w, m.headerRect.h,
		m.theme.borderActive, m.theme.paneTitleActive, badgeStyle, 1,
	)

	var parts []string
	parts = append(parts, headerPane)

	if m.showFilterBar() {
		fBorder := m.theme.borderInactive
		fTitle := m.theme.paneTitleInactive
		if m.filterActive {
			fBorder = m.theme.borderActive
			fTitle = m.theme.paneTitleActive
		}
		parts = append(parts, renderTitledPane(
			"Filter", fmt.Sprintf("%d shown", len(m.list.Items())), m.filter.View(),
			m.filterRect.w, m.filterRect.h,
			fBorder, fTitle, m.theme.paneMeta, 1,
		))
	}

	leftBorder := m.theme.borderInactive
	leftTitleStyle := m.theme.paneTitleInactive
	rightBorder := m.theme.borderInactive
	rightTitleStyle := m.theme.paneTitleInactive
	if m.paneIdx == 0 {
		leftBorder = m.theme.borderActive
		leftTitleStyle = m.theme.paneTitleActive
	} else {
		rightBorder = m.theme.borderActive
		rightTitleStyle = m.theme.paneTitleActive
	}

	var body string
	switch m.tab {
	case tabKeys:
		leftPane := renderTitledPane(
			fmt.Sprintf("Keys (%d)", len(m.list.Items())), "", m.list.View(),
			m.leftRect.w, m.leftRect.h, leftBorder, leftTitleStyle, m.theme.paneMeta, 1,
		)
		rightPane := renderTitledPane(
			"Key Details", "", m.detail.View(),
			m.rightRect.w, m.rightRect.h, rightBorder, rightTitleStyle, m.theme.paneMeta, 1,
		)
		body = lipgloss.JoinHorizontal(lipgloss.Top, leftPane, rightPane)

	case tabActivity:
		modeLbl := "All"
		switch m.activityMode {
		case activityDenied:
			modeLbl = "Denied only"
		case activityForwarded:
			modeLbl = "Forwarded only"
		}
		leftPane := renderTitledPane(
			fmt.Sprintf("Signing Activity (%d)", len(m.list.Items())), modeLbl, m.list.View(),
			m.leftRect.w, m.leftRect.h, leftBorder, leftTitleStyle, m.theme.paneMeta, 1,
		)
		rightPane := renderTitledPane(
			"Event Details", "", m.detail.View(),
			m.rightRect.w, m.rightRect.h, rightBorder, rightTitleStyle, m.theme.paneMeta, 1,
		)
		body = lipgloss.JoinHorizontal(lipgloss.Top, leftPane, rightPane)

	case tabApprovals:
		content := m.list.View()
		if len(m.status.Approvals) == 0 {
			content = m.theme.statusMuted.Render(fmt.Sprintf(
				"No active cached approvals.\n\nApproval policy is %q — approvals appear here while apps are authorized until lock or TTL expiry.",
				sanitizeInline(string(m.status.ApprovalMode)),
			))
		}
		body = renderTitledPane(
			fmt.Sprintf("Cached App Approvals (%d)", len(m.status.Approvals)), "x revoke • X clear all", content,
			m.leftRect.w, m.leftRect.h, m.theme.borderActive, m.theme.paneTitleActive, m.theme.paneMeta, 1,
		)

	case tabDoctor:
		leftPane := renderTitledPane(
			"SSH Doctor", "r re-check", m.docView.View(),
			m.leftRect.w, m.leftRect.h, leftBorder, leftTitleStyle, m.theme.paneMeta, 1,
		)
		rightPane := renderTitledPane(
			"~/.ssh/enpass/config", "S sync", m.cfgView.View(),
			m.rightRect.w, m.rightRect.h, rightBorder, rightTitleStyle, m.theme.paneMeta, 1,
		)
		body = lipgloss.JoinHorizontal(lipgloss.Top, leftPane, rightPane)
	}
	parts = append(parts, body)

	stStyle := m.theme.statusMuted
	switch m.statusKind {
	case statusKindOK:
		stStyle = m.theme.statusOK
	case statusKindWarn:
		stStyle = m.theme.statusWarn
	case statusKindErr:
		stStyle = m.theme.statusErr
	}
	parts = append(parts, stStyle.Render(ansi.Truncate(" "+m.statusText, m.width, "…")))

	maxHelpH := max(1, m.height-sshHeaderHeight-m.filterRect.h-1-3)
	rawHelp := m.help.View(m.keys)
	helpLines := strings.Split(rawHelp, "\n")
	if len(helpLines) > maxHelpH {
		helpLines = helpLines[:maxHelpH]
	}
	for i := range helpLines {
		if lipgloss.Width(helpLines[i]) > m.width {
			helpLines[i] = ansi.Truncate(helpLines[i], m.width, "…")
		}
	}
	parts = append(parts, strings.Join(helpLines, "\n"))

	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m sshModel) renderModal() string {
	boxW := min(max(36, m.width-8), 62)
	var body string

	switch m.modal {
	case modalLock:
		body = lipgloss.JoinVertical(
			lipgloss.Left,
			m.theme.modalTitle.Render("Lock SSH Agent"),
			"",
			m.theme.modalBody.Render("Wipe private keys and cached app approvals from memory?"),
			"",
			fmt.Sprintf("%s  %s",
				m.theme.modalDangerKey.Render("[y / enter] Lock"),
				m.theme.modalSafeKey.Render("[n / esc] Cancel"),
			),
		)
	case modalRevokeOne:
		desc := "(approval)"
		if m.modalTarget != nil {
			desc = sanitizeInline(m.modalTarget.KeyTitle) + " • " + sanitizeInline(m.modalTarget.DisplayScope)
		}
		body = lipgloss.JoinVertical(
			lipgloss.Left,
			m.theme.modalTitle.Render("Revoke Approval"),
			"",
			m.theme.modalBody.Render(ansi.Truncate("Revoke cached authorization for "+desc+"?", boxW-6, "…")),
			"",
			fmt.Sprintf("%s  %s",
				m.theme.modalDangerKey.Render("[y / enter] Revoke"),
				m.theme.modalSafeKey.Render("[n / esc] Cancel"),
			),
		)
	case modalClearApprovals:
		body = lipgloss.JoinVertical(
			lipgloss.Left,
			m.theme.modalTitle.Render("Clear All Approvals"),
			"",
			m.theme.modalBody.Render(fmt.Sprintf("Revoke all %d cached app authorizations?", len(m.status.Approvals))),
			"",
			fmt.Sprintf("%s  %s",
				m.theme.modalDangerKey.Render("[y / enter] Clear all"),
				m.theme.modalSafeKey.Render("[n / esc] Cancel"),
			),
		)
	case modalSSHPicker:
		var lines []string
		lines = append(lines, m.theme.paneTitleActive.Render("Select SSH Host Bookmark"), "")
		for i, a := range m.pickerItems {
			prefix := "  "
			st := m.theme.rowTitle
			if i == m.pickerCursor {
				prefix = m.theme.rowPointer.Render("▸ ")
				st = m.theme.rowSelectedTitle
			}
			num := ""
			if i < 9 {
				num = fmt.Sprintf("[%d] ", i+1)
			}
			lines = append(lines, prefix+st.Render(ansi.Truncate(num+sanitizeInline(a), boxW-8, "…")))
		}
		lines = append(lines, "", m.theme.statusMuted.Render("[1-9 / enter] Connect  [esc] Cancel"))
		body = lipgloss.JoinVertical(lipgloss.Left, lines...)
	}

	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(m.theme.modalBorder).
		Padding(1, 2).
		Width(boxW).
		Render(body)
}

func (m sshModel) composeSSHModal(base, dialog string) *lipgloss.Compositor {
	dw, dh := lipgloss.Size(dialog)
	x := max(0, (m.width-dw)/2)
	y := max(0, (m.height-dh)/2)
	return lipgloss.NewCompositor(
		lipgloss.NewLayer(base).ID("base"),
		lipgloss.NewLayer(dialog).ID("modal").X(x).Y(y).Z(1),
	)
}

func statusKeyToLoadedKey(k sshagent.StatusKeySummary) sshagent.LoadedKey {
	var pub ssh.PublicKey
	if k.PublicKey != "" {
		if parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey)); err == nil {
			pub = parsed
		}
	}
	var bms []sshagent.SSHBookmark
	for _, bm := range k.Bookmarks {
		bms = append(bms, sshagent.SSHBookmark{
			Aliases:  append([]string(nil), bm.Aliases...),
			HostName: bm.HostName,
			User:     bm.User,
			Port:     bm.Port,
		})
	}
	return sshagent.LoadedKey{
		PublicKeyInfo: sshagent.PublicKeyInfo{
			VaultName:   k.Vault,
			ItemUUID:    k.ItemUUID,
			ItemTitle:   k.Title,
			KeyType:     k.KeyType,
			Fingerprint: k.Fingerprint,
			Comment:     k.Comment,
			Category:    k.Category,
			Tags:        append([]string(nil), k.Tags...),
			PublicKey:   pub,
			Bookmarks:   bms,
		},
	}
}

func normalizeAuthorizedKey(raw string) string {
	fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(raw), "key::"))
	if len(fields) >= 2 {
		return fields[0] + " " + fields[1]
	}
	return ""
}

func isConnectableAlias(alias string) bool {
	a := strings.TrimSpace(alias)
	if a == "" || strings.HasPrefix(a, "-") || strings.ContainsAny(a, "*?") {
		return false
	}
	return sshagent.IsSafeSSHConfigToken(a)
}

func connectableAliases(bms []sshagent.SSHBookmark) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, bm := range bms {
		for _, a := range bm.Aliases {
			a = strings.TrimSpace(a)
			if !isConnectableAlias(a) {
				continue
			}
			low := strings.ToLower(a)
			if _, ok := seen[low]; ok {
				continue
			}
			seen[low] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func setEnvVar(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+val)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+val)
	}
	return out
}
