package tui

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/hazcod/enpass-cli/pkg/sshagent"
)

type keyListItem struct {
	key        sshagent.StatusKeySummary
	aliases    []string
	bookmarks  []sshagent.SSHBookmark
	isGitSign  bool
	pubPath    string
	pubPermStr string
}

func (i keyListItem) FilterValue() string {
	return i.key.Title + " " + i.key.Vault + " " + strings.Join(i.aliases, " ") + " " + strings.Join(i.key.Tags, " ")
}

type activityListItem struct {
	entry sshagent.AuditEntry
}

func (i activityListItem) FilterValue() string {
	return i.entry.KeyTitle + " " + i.entry.Caller + " " + i.entry.Reason
}

type approvalListItem struct {
	approval sshagent.ApprovalSummary
}

func (i approvalListItem) FilterValue() string {
	return i.approval.KeyTitle + " " + i.approval.DisplayScope
}

type sshListDelegate struct {
	th      theme
	compact bool
}

func (d sshListDelegate) Height() int {
	if d.compact {
		return 1
	}
	return 2
}

func (d sshListDelegate) Spacing() int                           { return 0 }
func (d sshListDelegate) Update(_ tea.Msg, _ *list.Model) tea.Cmd { return nil }

func (d sshListDelegate) Render(w io.Writer, m list.Model, index int, item list.Item) {
	rowW := max(10, m.Width())
	selected := index == m.Index()

	switch it := item.(type) {
	case keyListItem:
		d.renderKeyRow(w, rowW, selected, it)
	case activityListItem:
		d.renderActivityRow(w, rowW, selected, it)
	case approvalListItem:
		d.renderApprovalRow(w, rowW, selected, it)
	}
}

func (d sshListDelegate) renderKeyRow(w io.Writer, rowW int, selected bool, it keyListItem) {
	title := sanitizeInline(it.key.Title)
	if title == "" {
		title = sanitizeInline(it.key.Fingerprint)
	}
	ktype := shortKeyType(it.key.KeyType)
	hostStr := ""
	if len(it.aliases) > 0 {
		hostStr = sanitizeInline(strings.Join(it.aliases, ", "))
	}

	prefix := "  "
	if selected {
		prefix = d.th.rowPointer.Render("▸ ")
	}
	prefixW := 2

	type badge struct {
		plain  string
		styled string
	}
	var right []badge
	sep := " "
	if selected {
		sep = lipgloss.NewStyle().Background(d.th.rowSelectedBg).Render(" ")
	}
	addBadge := func(txt string, st lipgloss.Style) {
		if txt == "" {
			return
		}
		if selected {
			st = st.Background(d.th.rowSelectedBg)
		}
		right = append(right, badge{plain: txt, styled: st.Render(txt)})
	}
	if ktype != "" {
		addBadge(ktype, d.th.badgeCategory)
	}
	if it.isGitSign {
		addBadge("GIT", d.th.badgeTOTP)
	}

	var plainParts, styledParts []string
	for _, b := range right {
		plainParts = append(plainParts, b.plain)
		styledParts = append(styledParts, b.styled)
	}
	badgesPlain := strings.Join(plainParts, " ")
	badgesStyled := strings.Join(styledParts, sep)
	badgesW := lipgloss.Width(badgesPlain)

	titleStyle := d.th.rowTitle
	subStyle := d.th.rowSubtitle
	gapStyle := lipgloss.NewStyle()
	if selected {
		titleStyle = d.th.rowSelectedTitle
		subStyle = d.th.rowSelectedSub
		gapStyle = gapStyle.Background(d.th.rowSelectedBg)
	}

	if d.compact {
		avail := rowW - prefixW
		if badgesW > 0 {
			avail -= badgesW + 2
		}
		avail = max(6, avail)
		subBudget := 0
		titleBudget := avail
		if hostStr != "" && avail >= 22 {
			subBudget = min(26, avail*2/5)
			titleBudget = avail - subBudget - 2
		}
		tt := ansi.Truncate(title, titleBudget, "…")
		ts := ""
		if subBudget > 0 {
			ts = ansi.Truncate(hostStr, subBudget, "…")
		}
		var b strings.Builder
		b.WriteString(prefix)
		b.WriteString(titleStyle.Render(tt))
		used := prefixW + lipgloss.Width(tt)
		if ts != "" {
			b.WriteString(gapStyle.Render("  "))
			b.WriteString(subStyle.Render(ts))
			used += 2 + lipgloss.Width(ts)
		}
		if badgesW > 0 {
			gap := max(1, rowW-used-badgesW)
			b.WriteString(gapStyle.Render(strings.Repeat(" ", gap)))
			b.WriteString(badgesStyled)
		} else if selected && used < rowW {
			b.WriteString(gapStyle.Render(strings.Repeat(" ", rowW-used)))
		}
		_, _ = fmt.Fprint(w, b.String())
		return
	}

	// 2-line narrow mode
	titleBudget := rowW - prefixW
	if badgesW > 0 {
		titleBudget -= badgesW + 1
	}
	tt := ansi.Truncate(title, max(4, titleBudget), "…")
	var l1 strings.Builder
	l1.WriteString(prefix)
	l1.WriteString(titleStyle.Render(tt))
	used1 := prefixW + lipgloss.Width(tt)
	if badgesW > 0 {
		gap := max(1, rowW-used1-badgesW)
		l1.WriteString(gapStyle.Render(strings.Repeat(" ", gap)))
		l1.WriteString(badgesStyled)
	} else if selected && used1 < rowW {
		l1.WriteString(gapStyle.Render(strings.Repeat(" ", rowW-used1)))
	}

	subLine := hostStr
	if subLine == "" {
		subLine = sanitizeInline(it.key.Vault)
	}
	ts := ansi.Truncate(subLine, max(1, rowW-prefixW), "…")
	l2Pad := rowW - prefixW - lipgloss.Width(ts)
	var l2 strings.Builder
	l2.WriteString(gapStyle.Render("  "))
	l2.WriteString(subStyle.Render(ts))
	if selected && l2Pad > 0 {
		l2.WriteString(gapStyle.Render(strings.Repeat(" ", l2Pad)))
	}
	_, _ = fmt.Fprintf(w, "%s\n%s", l1.String(), l2.String())
}

func (d sshListDelegate) renderActivityRow(w io.Writer, rowW int, selected bool, it activityListItem) {
	ev := it.entry
	prefix := "  "
	if selected {
		prefix = d.th.rowPointer.Render("▸ ")
	}
	gapStyle := lipgloss.NewStyle()
	titleStyle := d.th.rowTitle
	subStyle := d.th.rowSubtitle
	decisionStyle := d.th.badgeTOTP
	decisionLabel := "ALLOW"
	if !ev.Allowed {
		decisionStyle = d.th.badgeTrashed
		decisionLabel = "DENY "
	}
	fwdStyle := d.th.badgeSSH
	if selected {
		gapStyle = gapStyle.Background(d.th.rowSelectedBg)
		titleStyle = d.th.rowSelectedTitle
		subStyle = d.th.rowSelectedSub
		decisionStyle = decisionStyle.Background(d.th.rowSelectedBg)
		fwdStyle = fwdStyle.Background(d.th.rowSelectedBg)
	}

	ts := ev.Timestamp.Local().Format("15:04:05")
	keyName := sanitizeInline(ev.KeyTitle)
	if keyName == "" {
		keyName = sanitizeInline(ev.KeyFP)
	}
	caller := sanitizeInline(ev.Caller)
	fwdPlain := ""
	fwdStyled := ""
	if ev.Forwarded {
		fwdPlain = " [FWD]"
		fwdStyled = gapStyle.Render(" ") + fwdStyle.Render("[FWD]")
	}

	head := fmt.Sprintf("%s ", ts)
	fixedW := 2 + len(head) + 5 + 1 + len(fwdPlain)
	remain := max(8, rowW-fixedW)
	keyBudget := min(22, remain/2)
	callerBudget := max(4, remain-keyBudget-2)

	tk := ansi.Truncate(keyName, keyBudget, "…")
	tc := ansi.Truncate(caller, callerBudget, "…")

	var line strings.Builder
	line.WriteString(prefix)
	line.WriteString(subStyle.Render(head))
	line.WriteString(decisionStyle.Render(decisionLabel))
	line.WriteString(gapStyle.Render(" "))
	line.WriteString(titleStyle.Render(tk))
	if tc != "" {
		line.WriteString(gapStyle.Render("  "))
		line.WriteString(subStyle.Render(tc))
	}
	line.WriteString(fwdStyled)

	used := 2 + len(head) + 5 + 1 + lipgloss.Width(tk) + len(fwdPlain)
	if tc != "" {
		used += 2 + lipgloss.Width(tc)
	}
	if selected && used < rowW {
		line.WriteString(gapStyle.Render(strings.Repeat(" ", rowW-used)))
	}
	_, _ = fmt.Fprint(w, line.String())
}

func (d sshListDelegate) renderApprovalRow(w io.Writer, rowW int, selected bool, it approvalListItem) {
	ap := it.approval
	prefix := "  "
	if selected {
		prefix = d.th.rowPointer.Render("▸ ")
	}
	gapStyle := lipgloss.NewStyle()
	titleStyle := d.th.rowTitle
	subStyle := d.th.rowSubtitle
	expStyle := d.th.badgeCategory
	if selected {
		gapStyle = gapStyle.Background(d.th.rowSelectedBg)
		titleStyle = d.th.rowSelectedTitle
		subStyle = d.th.rowSelectedSub
		expStyle = expStyle.Background(d.th.rowSelectedBg)
	}

	expText := "until lock"
	if !ap.UntilLock && !ap.ExpiresAt.IsZero() {
		if rem := time.Until(ap.ExpiresAt).Round(time.Second); rem > 0 {
			expText = fmt.Sprintf("expires in %s", rem)
		} else {
			expText = "expired"
		}
	}

	title := sanitizeInline(ap.KeyTitle)
	if title == "" {
		title = sanitizeInline(ap.Fingerprint)
	}
	scope := sanitizeInline(ap.DisplayScope)

	avail := max(10, rowW-2-len(expText)-2)
	titleBudget := min(26, avail/2)
	scopeBudget := max(4, avail-titleBudget-2)
	tt := ansi.Truncate(title, titleBudget, "…")
	ts := ansi.Truncate(scope, scopeBudget, "…")

	var line strings.Builder
	line.WriteString(prefix)
	line.WriteString(titleStyle.Render(tt))
	line.WriteString(gapStyle.Render("  "))
	line.WriteString(subStyle.Render(ts))
	used := 2 + lipgloss.Width(tt) + 2 + lipgloss.Width(ts)
	gap := max(1, rowW-used-len(expText))
	line.WriteString(gapStyle.Render(strings.Repeat(" ", gap)))
	line.WriteString(expStyle.Render(expText))

	if d.compact {
		_, _ = fmt.Fprint(w, line.String())
		return
	}
	_, _ = fmt.Fprintf(w, "%s\n%s", line.String(), gapStyle.Render("  "+ansi.Truncate(sanitizeInline(ap.Fingerprint), max(1, rowW-2), "…")))
}

func shortKeyType(kt string) string {
	switch strings.ToLower(strings.TrimSpace(kt)) {
	case "ssh-ed25519":
		return "ed25519"
	case "ssh-rsa":
		return "rsa"
	case "ecdsa-sha2-nistp256":
		return "ecdsa256"
	case "ecdsa-sha2-nistp384":
		return "ecdsa384"
	case "ecdsa-sha2-nistp521":
		return "ecdsa521"
	default:
		return strings.TrimPrefix(sanitizeInline(kt), "ssh-")
	}
}

func formatKeyDetail(item keyListItem, approvals []sshagent.ApprovalSummary, events []sshagent.AuditEntry, th theme) string {
	var b strings.Builder

	title := sanitizeInline(item.key.Title)
	if title == "" {
		title = "(unnamed key)"
	}
	b.WriteString(th.detailTitle.Render(title))
	b.WriteByte('\n')

	var meta []string
	if v := sanitizeInline(item.key.Vault); v != "" {
		meta = append(meta, th.detailMeta.Render("vault: "+v))
	}
	if item.key.KeyType != "" {
		meta = append(meta, th.detailSubtitle.Render(sanitizeInline(item.key.KeyType)))
	}
	if len(item.key.Tags) > 0 {
		cleanTags := make([]string, 0, len(item.key.Tags))
		for _, t := range item.key.Tags {
			if ct := sanitizeInline(t); ct != "" {
				cleanTags = append(cleanTags, ct)
			}
		}
		if len(cleanTags) > 0 {
			meta = append(meta, th.detailMeta.Render("tags: "+strings.Join(cleanTags, ", ")))
		}
	}
	if len(meta) > 0 {
		b.WriteString(strings.Join(meta, "  •  "))
		b.WriteByte('\n')
	}
	if item.isGitSign {
		b.WriteString(th.badgeTOTP.Render("[GIT SIGNING KEY]"))
		b.WriteByte('\n')
	}
	b.WriteByte('\n')

	writeKV := func(k, v string) {
		if v == "" {
			return
		}
		b.WriteString("  ")
		b.WriteString(th.fieldLabel.Render(k + ":"))
		b.WriteByte(' ')
		b.WriteString(th.fieldValue.Render(sanitizeInline(v)))
		b.WriteByte('\n')
	}

	writeKV("Fingerprint", item.key.Fingerprint)
	writeKV("Comment", item.key.Comment)
	if item.pubPath != "" {
		info := item.pubPath
		if item.pubPermStr != "" {
			info += " (" + item.pubPermStr + ")"
		}
		writeKV("Pub File", info)
	}
	if item.key.PublicKey != "" {
		b.WriteString("  ")
		b.WriteString(th.fieldLabel.Render("Public Key:"))
		b.WriteByte('\n')
		b.WriteString("    ")
		b.WriteString(th.fieldValue.Render(sanitizeInline(item.key.PublicKey)))
		b.WriteByte('\n')
	}

	b.WriteByte('\n')
	b.WriteString(th.sectionHeader.Render("Host Bookmarks"))
	b.WriteByte('\n')
	if len(item.bookmarks) == 0 {
		b.WriteString("  " + th.statusMuted.Render("None configured (add ssh://user@host URL in Enpass or [[ssh-keys]] rule)") + "\n")
	} else {
		for _, bm := range item.bookmarks {
			var opts []string
			if bm.User != "" {
				opts = append(opts, "user="+sanitizeInline(bm.User))
			}
			if bm.HostName != "" {
				opts = append(opts, "host="+sanitizeInline(bm.HostName))
			}
			if bm.Port > 0 {
				opts = append(opts, fmt.Sprintf("port=%d", bm.Port))
			}
			line := "  " + sanitizeInline(strings.Join(bm.Aliases, " "))
			if len(opts) > 0 {
				line += "  (" + strings.Join(opts, ", ") + ")"
			}
			b.WriteString(th.fieldValue.Render(line) + "\n")
		}
		if len(connectableAliases(item.bookmarks)) > 0 {
			b.WriteString("  " + th.statusMuted.Render("Press o to open interactive SSH session") + "\n")
		}
	}

	b.WriteByte('\n')
	b.WriteString(th.sectionHeader.Render("Active Approvals"))
	b.WriteByte('\n')
	matchedApprovals := 0
	for _, ap := range approvals {
		if ap.Fingerprint != item.key.Fingerprint {
			continue
		}
		matchedApprovals++
		exp := "until lock"
		if !ap.UntilLock && !ap.ExpiresAt.IsZero() {
			if rem := time.Until(ap.ExpiresAt).Round(time.Second); rem > 0 {
				exp = "expires in " + rem.String()
			}
		}
		b.WriteString(fmt.Sprintf("  %s  (%s)\n",
			th.fieldValue.Render(sanitizeInline(ap.DisplayScope)),
			th.statusMuted.Render(exp),
		))
	}
	if matchedApprovals == 0 {
		b.WriteString("  " + th.statusMuted.Render("No cached approvals for this key") + "\n")
	}

	b.WriteByte('\n')
	b.WriteString(th.sectionHeader.Render("Recent Signings"))
	b.WriteByte('\n')
	shown := 0
	for i := len(events) - 1; i >= 0 && shown < 5; i-- {
		ev := events[i]
		if ev.KeyFP != item.key.Fingerprint {
			continue
		}
		shown++
		dec := th.badgeTOTP.Render("ALLOW")
		if !ev.Allowed {
			dec = th.badgeTrashed.Render("DENY ")
		}
		fwd := ""
		if ev.Forwarded {
			fwd = " " + th.badgeSSH.Render("[FWD]")
		}
		b.WriteString(fmt.Sprintf("  %s %s %s%s\n",
			th.statusMuted.Render(ev.Timestamp.Local().Format("15:04:05")),
			dec,
			th.fieldValue.Render(sanitizeInline(ev.Caller)),
			fwd,
		))
	}
	if shown == 0 {
		b.WriteString("  " + th.statusMuted.Render("No signing activity recorded for this key") + "\n")
	}

	return b.String()
}

func formatActivityDetail(ev sshagent.AuditEntry, th theme) string {
	var b strings.Builder
	dec := th.badgeTOTP.Render("ALLOWED")
	if !ev.Allowed {
		dec = th.badgeTrashed.Render("DENIED")
	}
	b.WriteString(th.detailTitle.Render(sanitizeInline(ev.KeyTitle)))
	b.WriteString("  ")
	b.WriteString(dec)
	if ev.Forwarded {
		b.WriteString("  ")
		b.WriteString(th.badgeSSH.Render("[FORWARDED]"))
	}
	b.WriteString("\n\n")

	writeKV := func(k, v string) {
		if v == "" {
			return
		}
		b.WriteString("  ")
		b.WriteString(th.fieldLabel.Render(k + ":"))
		b.WriteByte(' ')
		b.WriteString(th.fieldValue.Render(sanitizeInline(v)))
		b.WriteByte('\n')
	}

	writeKV("Time", ev.Timestamp.Local().Format(time.RFC3339))
	writeKV("Fingerprint", ev.KeyFP)
	writeKV("Caller", ev.Caller)
	writeKV("Forwarded", fmt.Sprintf("%v", ev.Forwarded))
	if ev.Reason != "" {
		writeKV("Reason", ev.Reason)
	}
	return b.String()
}

func formatDoctorChecks(checks []DoctorCheck, th theme) string {
	if len(checks) == 0 {
		return th.statusMuted.Render("Running diagnostics...")
	}
	var b strings.Builder
	for i, c := range checks {
		if i > 0 {
			b.WriteByte('\n')
		}
		var mark string
		switch c.Status {
		case DoctorOK:
			mark = th.statusOK.Render("[OK]")
		case DoctorWarn:
			mark = th.statusWarn.Render("[WARN]")
		default:
			mark = th.statusErr.Render("[FAIL]")
		}
		b.WriteString(fmt.Sprintf("%s %s\n", mark, th.detailTitle.Render(sanitizeInline(c.Name))))
		if c.Detail != "" {
			b.WriteString("  " + th.fieldValue.Render(sanitizeInline(c.Detail)) + "\n")
		}
		if c.Hint != "" {
			b.WriteString("  " + th.statusMuted.Render("Hint: "+sanitizeInline(c.Hint)) + "\n")
		}
	}
	return b.String()
}

func resolvePubFileStatus(sshDir, title, fp string) (pubPath, permStr string) {
	if sshDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", ""
		}
		sshDir = filepath.Join(home, ".ssh")
	}
	candidate := filepath.Join(sshDir, "enpass", "keys", sshagent.ExportedPubFilename(title, fp))
	info, err := os.Stat(candidate)
	if err != nil {
		return "", ""
	}
	perm := info.Mode().Perm()
	if perm&0o077 != 0 {
		return candidate, fmt.Sprintf("%04o - should be 0600!", perm)
	}
	return candidate, fmt.Sprintf("%04o", perm)
}
