package tui

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/hazcod/enpass-cli/pkg/clipboard"
	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/rivo/tview"
)

// Options configures the interactive 2-pane TUI.
type Options struct {
	IncludeTrashed  bool
	IncludeArchived bool
	ClipboardClear  time.Duration
	OnTrash         func(entryUUID string) error
}

// Run launches the interactive 2-pane Enpass terminal UI.
func Run(entries []Entry, opts Options) error {
	app := tview.NewApplication()

	var (
		mu             sync.Mutex
		visible        = FilterEntries(entries, "", opts.IncludeTrashed, opts.IncludeArchived)
		selectedIdx    = 0
		revealSecrets  = false
		statusMessage  = "Keys: [/] Search  [p/Enter] Pass  [u] User  [t] TOTP  [k] SSH Pub  [r] Reveal  [d] Trash  [q] Quit"
		clearDeadline  time.Time
		clearTargetMsg string
	)

	searchInput := tview.NewInputField().
		SetLabel(" Search: ").
		SetFieldBackgroundColor(tcell.ColorDarkSlateGray).
		SetFieldTextColor(tcell.ColorWhite)

	table := tview.NewTable().
		SetBorders(false).
		SetSelectable(true, false).
		SetFixed(1, 0)
	table.SetBorder(true).SetTitle(" Entries ")

	detail := tview.NewTextView().
		SetDynamicColors(true).
		SetScrollable(true).
		SetWrap(true)
	detail.SetBorder(true).SetTitle(" Details ")

	statusBar := tview.NewTextView().
		SetDynamicColors(true)

	setStatus := func(msg string) {
		mu.Lock()
		statusMessage = msg
		mu.Unlock()
		statusBar.SetText(" " + msg)
	}

	copySecret := func(label, value string, sensitive bool) {
		if value == "" {
			setStatus(fmt.Sprintf("[yellow]No %s available for this entry[-]", label))
			return
		}
		var err error
		if sensitive {
			err = clipboard.WriteSensitive(value)
		} else {
			err = clipboard.WriteAll(value)
		}
		if err != nil {
			setStatus(fmt.Sprintf("[red]Clipboard error: %v[-]", err))
			return
		}
		if sensitive && opts.ClipboardClear > 0 {
			if err := clipboard.ScheduleClear(value, opts.ClipboardClear); err != nil {
				setStatus(fmt.Sprintf("[yellow]Copied %s (auto-clear unavailable: %s)[-]", tview.Escape(label), tview.Escape(err.Error())))
				return
			}
			mu.Lock()
			clearDeadline = time.Now().Add(opts.ClipboardClear)
			clearTargetMsg = fmt.Sprintf("Copied %s", label)
			mu.Unlock()
			setStatus(fmt.Sprintf("[green]Copied %s (auto-clearing in %ds)[-]", tview.Escape(label), int(opts.ClipboardClear.Seconds())))
		} else {
			setStatus(fmt.Sprintf("[green]Copied %s[-]", tview.Escape(label)))
		}
	}

	renderDetail := func() {
		mu.Lock()
		var cur *Entry
		if selectedIdx >= 0 && selectedIdx < len(visible) {
			e := visible[selectedIdx]
			cur = &e
		}
		rev := revealSecrets
		mu.Unlock()

		if cur == nil {
			detail.SetText(" [gray]No matching entries.[-]")
			return
		}
		detail.SetText(FormatEntryDetail(*cur, rev, time.Now()))
	}

	renderTable := func(query string) {
		filtered := FilterEntries(entries, query, opts.IncludeTrashed, opts.IncludeArchived)
		mu.Lock()
		visible = filtered
		if selectedIdx >= len(visible) {
			selectedIdx = 0
		}
		mu.Unlock()

		table.Clear()
		table.SetCell(0, 0, tview.NewTableCell("Title").SetTextColor(tcell.ColorYellow).SetSelectable(false))
		table.SetCell(0, 1, tview.NewTableCell("Subtitle").SetTextColor(tcell.ColorYellow).SetSelectable(false))
		table.SetCell(0, 2, tview.NewTableCell("Badges").SetTextColor(tcell.ColorYellow).SetSelectable(false))

		for i, e := range filtered {
			var badges []string
			if e.Category != "" {
				badges = append(badges, e.Category)
			}
			if e.HasTOTP() {
				badges = append(badges, "2FA")
			}
			if e.SSHPublicKey() != "" {
				badges = append(badges, "SSH")
			}
			table.SetCell(i+1, 0, tview.NewTableCell(tview.Escape(e.Title)))
			table.SetCell(i+1, 1, tview.NewTableCell(tview.Escape(e.Subtitle)).SetTextColor(tcell.ColorGray))
			table.SetCell(i+1, 2, tview.NewTableCell(tview.Escape(strings.Join(badges, " "))).SetTextColor(tcell.ColorTeal))
		}

		table.SetTitle(fmt.Sprintf(" Entries (%d) ", len(filtered)))
		if len(filtered) > 0 {
			table.Select(1, 0)
		}
		renderDetail()
	}

	table.SetSelectionChangedFunc(func(row, _ int) {
		if row <= 0 {
			return
		}
		mu.Lock()
		if row-1 < len(visible) {
			selectedIdx = row - 1
		}
		mu.Unlock()
		renderDetail()
	})

	table.SetSelectedFunc(func(row, _ int) {
		// Guard against header row (fixes historic row-1 panic bug).
		if row <= 0 {
			return
		}
		mu.Lock()
		if row-1 >= len(visible) {
			mu.Unlock()
			return
		}
		e := visible[row-1]
		mu.Unlock()
		copySecret("password for "+e.Title, e.PrimaryPassword(), true)
	})

	searchInput.SetChangedFunc(func(text string) {
		renderTable(text)
	})

	searchInput.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEnter || key == tcell.KeyEscape || key == tcell.KeyTab || key == tcell.KeyDown {
			app.SetFocus(table)
		}
	})

	table.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		mu.Lock()
		var cur *Entry
		if selectedIdx >= 0 && selectedIdx < len(visible) {
			e := visible[selectedIdx]
			cur = &e
		}
		mu.Unlock()

		switch event.Key() {
		case tcell.KeyEscape:
			app.Stop()
			return nil
		case tcell.KeyTab:
			app.SetFocus(searchInput)
			return nil
		}

		switch event.Rune() {
		case '/':
			app.SetFocus(searchInput)
			return nil
		case 'q':
			app.Stop()
			return nil
		case 'r':
			mu.Lock()
			revealSecrets = !revealSecrets
			mu.Unlock()
			renderDetail()
			return nil
		case 'p':
			if cur != nil {
				copySecret("password for "+cur.Title, cur.PrimaryPassword(), true)
			}
			return nil
		case 'u':
			if cur != nil {
				copySecret("username for "+cur.Title, cur.PrimaryUsername(), false)
			}
			return nil
		case 't':
			if cur != nil {
				if sec := cur.TOTPSecret(); sec != "" {
					if code, err := enpass.ComputeTOTP(sec, time.Now()); err == nil {
						copySecret("TOTP for "+cur.Title, code, true)
					} else {
						setStatus(fmt.Sprintf("[red]TOTP error: %s[-]", tview.Escape(err.Error())))
					}
				} else {
					setStatus("[yellow]No TOTP field in this entry[-]")
				}
			}
			return nil
		case 'k':
			if cur != nil {
				copySecret("SSH public key for "+cur.Title, cur.SSHPublicKey(), false)
			}
			return nil
		case 'd':
			if cur != nil && opts.OnTrash != nil {
				if err := opts.OnTrash(cur.UUID); err != nil {
					setStatus(fmt.Sprintf("[red]Trash failed: %s[-]", tview.Escape(err.Error())))
				} else {
					for i := range entries {
						if entries[i].UUID == cur.UUID {
							entries[i].Trashed = true
							break
						}
					}
					setStatus(fmt.Sprintf("[yellow]Moved %s to trash[-]", tview.Escape(fmt.Sprintf("%q", cur.Title))))
					renderTable(searchInput.GetText())
				}
			}
			return nil
		}
		return event
	})

	body := tview.NewFlex().
		AddItem(table, 0, 2, true).
		AddItem(detail, 0, 3, false)

	root := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(searchInput, 1, 0, false).
		AddItem(body, 0, 1, true).
		AddItem(statusBar, 1, 0, false)

	renderTable("")
	setStatus(statusMessage)

	// Background 1-second ticker for live TOTP countdown & clipboard clear timer.
	stopTick := make(chan struct{})
	defer close(stopTick)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopTick:
				return
			case now := <-ticker.C:
				app.QueueUpdateDraw(func() {
					renderDetail()
					mu.Lock()
					dl := clearDeadline
					msg := clearTargetMsg
					mu.Unlock()
					if !dl.IsZero() {
						rem := int(time.Until(dl).Seconds())
						if rem > 0 {
							statusBar.SetText(fmt.Sprintf(" [green]%s (clearing clipboard in %ds)[-]", tview.Escape(msg), rem))
						} else {
							mu.Lock()
							clearDeadline = time.Time{}
							mu.Unlock()
							statusBar.SetText(" [gray]Clipboard cleared[-]")
						}
					}
					_ = now
				})
			}
		}
	}()

	return app.SetRoot(root, true).SetFocus(table).EnableMouse(true).Run()
}

// FormatEntryDetail renders a rich tview-tagged detail view for one entry.
func FormatEntryDetail(e Entry, reveal bool, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[::b][white]%s[-][::-]\n", tview.Escape(e.Title))
	if e.Subtitle != "" {
		fmt.Fprintf(&b, "[gray]%s[-]\n", tview.Escape(e.Subtitle))
	}
	if e.Category != "" || len(e.Tags) > 0 {
		meta := e.Category
		if len(e.Tags) > 0 {
			meta += "  tags: " + strings.Join(e.Tags, ", ")
		}
		fmt.Fprintf(&b, "[teal]%s[-]\n", tview.Escape(strings.TrimSpace(meta)))
	}
	b.WriteString("\n")

	for _, f := range e.Fields {
		name := f.Label
		if name == "" {
			name = f.Type
		}
		if f.Type == "section" {
			fmt.Fprintf(&b, "\n[yellow::b]%s[-::-]\n", tview.Escape(name))
			continue
		}
		if f.Value == "" {
			continue
		}
		if f.Type == "totp" {
			code, period, rem, err := enpass.ComputeTOTPWithPeriod(f.Value, now)
			if err == nil && period > 0 {
				filled := rem * 10 / period
				if filled < 0 {
					filled = 0
				} else if filled > 10 {
					filled = 10
				}
				bar := strings.Repeat("#", filled) + strings.Repeat("-", 10-filled)
				fmt.Fprintf(&b, "  [aqua]%s:[-] [green::b]%s[-::-]  [%s] %2ds\n", tview.Escape(name), code, bar, rem)
			} else {
				fmt.Fprintf(&b, "  [aqua]%s:[-] <dynamic TOTP>\n", tview.Escape(name))
			}
			continue
		}

		val := f.Value
		if f.Sensitive && !reveal {
			val = "••••••••••••"
		}
		fmt.Fprintf(&b, "  [aqua]%s:[-] %s\n", tview.Escape(name), tview.Escape(val))
	}

	if strings.TrimSpace(e.Note) != "" {
		b.WriteString("\n[yellow::b]Notes[-::-]\n")
		noteText := e.Note
		if !reveal {
			noteText = "••••••••••••"
		}
		b.WriteString("  " + tview.Escape(noteText) + "\n")
	}

	return b.String()
}
