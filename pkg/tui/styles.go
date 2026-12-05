package tui

import (
	"image/color"
	"strings"
	"unicode"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

type theme struct {
	borderActive   color.Color
	borderInactive color.Color

	paneTitleActive   lipgloss.Style
	paneTitleInactive lipgloss.Style
	paneMeta          lipgloss.Style

	rowTitle         lipgloss.Style
	rowSubtitle      lipgloss.Style
	rowSelectedBg    color.Color
	rowSelectedTitle lipgloss.Style
	rowSelectedSub   lipgloss.Style
	rowPointer       lipgloss.Style

	badgeCategory lipgloss.Style
	badgeTOTP     lipgloss.Style
	badgeSSH      lipgloss.Style
	badgeTrashed  lipgloss.Style
	badgeArchived lipgloss.Style

	detailTitle    lipgloss.Style
	detailSubtitle lipgloss.Style
	detailMeta     lipgloss.Style
	sectionHeader  lipgloss.Style
	fieldLabel     lipgloss.Style
	fieldValue     lipgloss.Style
	fieldMasked    lipgloss.Style
	totpCode       lipgloss.Style
	totpCodeWarn   lipgloss.Style
	totpBarColor   color.Color
	totpBarWarn    color.Color
	totpBarEmpty   color.Color
	totpTimer      lipgloss.Style
	totpTimerWarn  lipgloss.Style

	statusOK    lipgloss.Style
	statusWarn  lipgloss.Style
	statusErr   lipgloss.Style
	statusMuted lipgloss.Style

	modalBorder    color.Color
	modalTitle     lipgloss.Style
	modalBody      lipgloss.Style
	modalDangerKey lipgloss.Style
	modalSafeKey   lipgloss.Style
}

func newTheme(isDark bool) theme {
	ld := lipgloss.LightDark(isDark)

	accent := ld(lipgloss.Color("#5A2D82"), lipgloss.Color("#7D56F4"))
	accentAlt := ld(lipgloss.Color("#0B7285"), lipgloss.Color("#22B8CF"))
	borderInact := ld(lipgloss.Color("#C4C4C4"), lipgloss.Color("#44475A"))
	danger := ld(lipgloss.Color("#C92A2A"), lipgloss.Color("#FF6B6B"))
	okColor := ld(lipgloss.Color("#2B8A3E"), lipgloss.Color("#51CF66"))
	warnColor := ld(lipgloss.Color("#B26A00"), lipgloss.Color("#FCC419"))
	fg := ld(lipgloss.Color("#1A1B1E"), lipgloss.Color("#F8F9FA"))
	muted := ld(lipgloss.Color("#6C757D"), lipgloss.Color("#868E96"))
	subdued := ld(lipgloss.Color("#868E96"), lipgloss.Color("#6C757D"))
	selectedBg := ld(lipgloss.Color("#E5DBFF"), lipgloss.Color("#342D5C"))
	selectedFg := ld(lipgloss.Color("#1A1B1E"), lipgloss.Color("#FFFFFF"))

	return theme{
		borderActive:   accent,
		borderInactive: borderInact,

		paneTitleActive:   lipgloss.NewStyle().Bold(true).Foreground(accent),
		paneTitleInactive: lipgloss.NewStyle().Bold(true).Foreground(muted),
		paneMeta:          lipgloss.NewStyle().Foreground(muted),

		rowTitle:         lipgloss.NewStyle().Foreground(fg),
		rowSubtitle:      lipgloss.NewStyle().Foreground(muted),
		rowSelectedBg:    selectedBg,
		rowSelectedTitle: lipgloss.NewStyle().Bold(true).Foreground(selectedFg).Background(selectedBg),
		rowSelectedSub:   lipgloss.NewStyle().Foreground(muted).Background(selectedBg),
		rowPointer:       lipgloss.NewStyle().Bold(true).Foreground(accent).Background(selectedBg),

		badgeCategory: lipgloss.NewStyle().Foreground(accentAlt),
		badgeTOTP:     lipgloss.NewStyle().Bold(true).Foreground(okColor),
		badgeSSH:      lipgloss.NewStyle().Bold(true).Foreground(warnColor),
		badgeTrashed:  lipgloss.NewStyle().Bold(true).Foreground(danger),
		badgeArchived: lipgloss.NewStyle().Foreground(muted),

		detailTitle:    lipgloss.NewStyle().Bold(true).Foreground(fg),
		detailSubtitle: lipgloss.NewStyle().Foreground(muted),
		detailMeta:     lipgloss.NewStyle().Foreground(accentAlt),
		sectionHeader:  lipgloss.NewStyle().Bold(true).Foreground(warnColor),
		fieldLabel:     lipgloss.NewStyle().Bold(true).Foreground(accentAlt),
		fieldValue:     lipgloss.NewStyle().Foreground(fg),
		fieldMasked:    lipgloss.NewStyle().Foreground(subdued),
		totpCode:       lipgloss.NewStyle().Bold(true).Foreground(okColor),
		totpCodeWarn:   lipgloss.NewStyle().Bold(true).Foreground(danger),
		totpBarColor:   okColor,
		totpBarWarn:    danger,
		totpBarEmpty:   subdued,
		totpTimer:      lipgloss.NewStyle().Foreground(muted),
		totpTimerWarn:  lipgloss.NewStyle().Bold(true).Foreground(danger),

		statusOK:    lipgloss.NewStyle().Foreground(okColor),
		statusWarn:  lipgloss.NewStyle().Foreground(warnColor),
		statusErr:   lipgloss.NewStyle().Bold(true).Foreground(danger),
		statusMuted: lipgloss.NewStyle().Foreground(muted),

		modalBorder:    danger,
		modalTitle:     lipgloss.NewStyle().Bold(true).Foreground(danger),
		modalBody:      lipgloss.NewStyle().Foreground(fg),
		modalDangerKey: lipgloss.NewStyle().Bold(true).Foreground(danger),
		modalSafeKey:   lipgloss.NewStyle().Bold(true).Foreground(okColor),
	}
}

// sanitizeInline strips ANSI/OSC escape sequences, newlines, and control runes
// so untrusted vault data cannot corrupt terminal layout or inject sequences.
func sanitizeInline(s string) string {
	s = ansi.Strip(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case isControlRune(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sanitizeMultiline strips ANSI/OSC escape sequences and dangerous control
// runes while preserving line breaks for multi-line values and notes.
func sanitizeMultiline(s string) string {
	s = ansi.Strip(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteByte('\n')
		case r == '\t':
			b.WriteString("  ")
		case isControlRune(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isControlRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	// Strip bidirectional override / format controls if non-printable besides ZWNJ/ZWJ.
	return unicode.IsControl(r)
}

// renderTitledPane renders a rounded-border box of exact dimensions width x height
// with title on the top-left border and optional rightMeta on the top-right border.
func renderTitledPane(
	title, rightMeta, content string,
	width, height int,
	borderColor color.Color,
	titleStyle, metaStyle lipgloss.Style,
	padH int,
) string {
	if width < 4 {
		width = 4
	}
	if height < 3 {
		height = 3
	}
	if padH < 0 {
		padH = 0
	}

	innerW := width - 2 - 2*padH
	if innerW < 1 {
		innerW = 1
	}
	innerH := height - 2
	if innerH < 1 {
		innerH = 1
	}

	// Clamp content lines so Lip Gloss never expands past innerH.
	lines := strings.Split(content, "\n")
	if len(lines) > innerH {
		lines = lines[:innerH]
	}
	for i := range lines {
		if lipgloss.Width(lines[i]) > innerW {
			lines[i] = ansi.Truncate(lines[i], innerW, "")
		}
	}
	clipped := strings.Join(lines, "\n")

	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderColor).
		Padding(0, padH).
		Width(width).
		Height(height).
		MaxHeight(height).
		Render(clipped)

	boxLines := strings.Split(box, "\n")
	if len(boxLines) == 0 {
		return box
	}
	boxLines[0] = buildTopBorder(title, rightMeta, width, borderColor, titleStyle, metaStyle)
	return strings.Join(boxLines, "\n")
}

func buildTopBorder(
	title, rightMeta string,
	width int,
	borderColor color.Color,
	titleStyle, metaStyle lipgloss.Style,
) string {
	bStyle := lipgloss.NewStyle().Foreground(borderColor)
	border := lipgloss.RoundedBorder()
	topChar := border.Top
	if topChar == "" {
		topChar = "─"
	}

	innerBudget := width - 2 // subtract ╭ and ╮
	if innerBudget <= 0 {
		return bStyle.Render(border.TopLeft + border.TopRight)
	}

	leftSeg := ""
	if title != "" {
		candidate := " " + sanitizeInline(title) + " "
		maxTitle := innerBudget - 2 // keep at least two ─ border segments
		if maxTitle > 0 {
			if lipgloss.Width(candidate) > maxTitle {
				candidate = ansi.Truncate(candidate, maxTitle, "… ")
			}
			leftSeg = titleStyle.Render(candidate)
		}
	}

	rightSeg := ""
	if rightMeta != "" {
		candidate := " " + sanitizeInline(rightMeta) + " "
		avail := innerBudget - lipgloss.Width(leftSeg) - 3
		if avail >= 4 {
			if lipgloss.Width(candidate) > avail {
				candidate = ansi.Truncate(candidate, avail, "… ")
			}
			rightSeg = metaStyle.Render(candidate)
		}
	}

	used := lipgloss.Width(leftSeg) + lipgloss.Width(rightSeg)
	dashes := innerBudget - used
	if dashes < 0 {
		dashes = 0
	}

	leftDash := ""
	midDash := ""
	rightDash := ""
	switch {
	case leftSeg != "" && rightSeg != "":
		if dashes >= 2 {
			leftDash = bStyle.Render(topChar)
			rightDash = bStyle.Render(topChar)
			midDash = bStyle.Render(strings.Repeat(topChar, dashes-2))
		} else {
			midDash = bStyle.Render(strings.Repeat(topChar, dashes))
		}
	case leftSeg != "":
		if dashes >= 1 {
			leftDash = bStyle.Render(topChar)
			midDash = bStyle.Render(strings.Repeat(topChar, dashes-1))
		}
	case rightSeg != "":
		if dashes >= 1 {
			rightDash = bStyle.Render(topChar)
			midDash = bStyle.Render(strings.Repeat(topChar, dashes-1))
		}
	default:
		midDash = bStyle.Render(strings.Repeat(topChar, dashes))
	}

	return bStyle.Render(border.TopLeft) +
		leftDash + leftSeg + midDash + rightSeg + rightDash +
		bStyle.Render(border.TopRight)
}
