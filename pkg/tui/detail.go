package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/progress"
	"github.com/hazcod/enpass-cli/pkg/enpass"
)

const maskedSecret = "••••••••••••"

// FormatEntryDetail renders a styled detail view for one entry using Lip Gloss.
func FormatEntryDetail(e Entry, reveal bool, now time.Time) string {
	return formatEntryDetail(e, reveal, now, newTheme(true), 0)
}

func formatEntryDetail(e Entry, reveal bool, now time.Time, th theme, contentWidth int) string {
	var b strings.Builder

	title := sanitizeInline(e.Title)
	if title == "" {
		title = "(untitled)"
	}
	b.WriteString(th.detailTitle.Render(title))
	b.WriteByte('\n')

	if sub := sanitizeInline(e.Subtitle); sub != "" {
		b.WriteString(th.detailSubtitle.Render(sub))
		b.WriteByte('\n')
	}

	var metaParts []string
	if cat := sanitizeInline(e.Category); cat != "" {
		metaParts = append(metaParts, th.detailMeta.Render(cat))
	}
	if len(e.Tags) > 0 {
		cleanTags := make([]string, 0, len(e.Tags))
		for _, tag := range e.Tags {
			if ct := sanitizeInline(tag); ct != "" {
				cleanTags = append(cleanTags, ct)
			}
		}
		if len(cleanTags) > 0 {
			metaParts = append(metaParts, th.detailMeta.Render("tags: "+strings.Join(cleanTags, ", ")))
		}
	}
	if e.Trashed {
		metaParts = append(metaParts, th.badgeTrashed.Render("[trashed]"))
	}
	if e.Archived {
		metaParts = append(metaParts, th.badgeArchived.Render("[archived]"))
	}
	if len(metaParts) > 0 {
		b.WriteString(strings.Join(metaParts, "  "))
		b.WriteByte('\n')
	}
	b.WriteByte('\n')

	barWidth := 12
	if contentWidth > 0 && contentWidth < 36 {
		barWidth = 8
	}

	for _, f := range e.Fields {
		name := sanitizeInline(f.Label)
		if name == "" {
			name = sanitizeInline(f.Type)
		}
		if f.Type == "section" {
			b.WriteByte('\n')
			b.WriteString(th.sectionHeader.Render(name))
			b.WriteByte('\n')
			continue
		}
		if f.Value == "" {
			continue
		}

		label := th.fieldLabel.Render(name + ":")
		if f.Type == "totp" {
			b.WriteString("  ")
			b.WriteString(label)
			b.WriteByte(' ')
			b.WriteString(renderTOTPValue(f.Value, now, th, barWidth))
			b.WriteByte('\n')
			continue
		}

		if f.Sensitive && !reveal {
			b.WriteString("  ")
			b.WriteString(label)
			b.WriteByte(' ')
			b.WriteString(th.fieldMasked.Render(maskedSecret))
			b.WriteByte('\n')
			continue
		}

		val := sanitizeMultiline(f.Value)
		if strings.Contains(val, "\n") {
			b.WriteString("  ")
			b.WriteString(label)
			b.WriteByte('\n')
			for _, line := range strings.Split(val, "\n") {
				b.WriteString("    ")
				b.WriteString(th.fieldValue.Render(line))
				b.WriteByte('\n')
			}
		} else {
			b.WriteString("  ")
			b.WriteString(label)
			b.WriteByte(' ')
			b.WriteString(th.fieldValue.Render(val))
			b.WriteByte('\n')
		}
	}

	if strings.TrimSpace(e.Note) != "" {
		b.WriteByte('\n')
		b.WriteString(th.sectionHeader.Render("Notes"))
		b.WriteByte('\n')
		if !reveal {
			b.WriteString("  ")
			b.WriteString(th.fieldMasked.Render(maskedSecret))
			b.WriteByte('\n')
		} else {
			note := sanitizeMultiline(e.Note)
			for _, line := range strings.Split(note, "\n") {
				b.WriteString("  ")
				b.WriteString(th.fieldValue.Render(line))
				b.WriteByte('\n')
			}
		}
	}

	return b.String()
}

func renderTOTPValue(secret string, now time.Time, th theme, barWidth int) string {
	code, period, rem, err := enpass.ComputeTOTPWithPeriod(secret, now)
	if err != nil || period <= 0 {
		return th.fieldMasked.Render("<dynamic TOTP>")
	}

	ratio := float64(rem) / float64(period)
	if ratio < 0 {
		ratio = 0
	} else if ratio > 1 {
		ratio = 1
	}

	codeStyle := th.totpCode
	timerStyle := th.totpTimer
	barFill := th.totpBarColor
	if rem <= 5 {
		codeStyle = th.totpCodeWarn
		timerStyle = th.totpTimerWarn
		barFill = th.totpBarWarn
	}

	bar := progress.New(
		progress.WithColors(barFill),
		progress.WithWidth(barWidth),
		progress.WithoutPercentage(),
	)
	bar.EmptyColor = th.totpBarEmpty

	return fmt.Sprintf("%s  %s %s",
		codeStyle.Render(code),
		bar.ViewAs(ratio),
		timerStyle.Render(fmt.Sprintf("%2ds", rem)),
	)
}
