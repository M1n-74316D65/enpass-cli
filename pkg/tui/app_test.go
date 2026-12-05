package tui

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
	"github.com/hazcod/enpass-cli/pkg/enpass"
)

func sampleEntries() []Entry {
	var longNotes strings.Builder
	for i := 0; i < 40; i++ {
		longNotes.WriteString("Line of secret note detail for viewport scrolling.\n")
	}
	return []Entry{
		{
			UUID:     "uuid-1",
			Title:    "Alpha Login",
			Subtitle: "alice@example.com",
			Category: "login",
			Tags:     []string{"work"},
			Note:     longNotes.String(),
			Fields: []Field{
				{Type: "username", Label: "Username", Value: "alice@example.com"},
				{Type: "password", Label: "Password", Sensitive: true, Value: "alpha-pw"},
			},
		},
		{
			UUID:     "uuid-2",
			Title:    "GitHub SSH & TOTP",
			Subtitle: "git@github.com",
			Category: "login",
			Tags:     []string{"ssh", "code"},
			Fields: []Field{
				{Type: "username", Label: "Username", Value: "git"},
				{Type: "password", Label: "Password", Sensitive: true, Value: "gh-pw"},
				{Type: "totp", Label: "One-time code", Sensitive: true, Value: "JBSWY3DPEHPK3PXP"},
				{Type: "text", Label: "Public Key", Value: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey alice@example.com"},
			},
		},
		{
			UUID:     "uuid-3",
			Title:    "Trashed Entry",
			Subtitle: "old@example.com",
			Category: "login",
			Trashed:  true,
			Fields: []Field{
				{Type: "password", Label: "Password", Sensitive: true, Value: "old-pw"},
			},
		},
	}
}

type recordedClip struct {
	text      string
	sensitive bool
}

func makeTestModel(entries []Entry, extra ...func(*Options)) (model, *[]recordedClip, *[]time.Duration, *time.Time) {
	now := time.Unix(1700000000, 0)
	var clips []recordedClip
	var clears []time.Duration
	var mu sync.Mutex

	opts := Options{
		VaultName:      "TestVault",
		ClipboardClear: 45 * time.Second,
		clipboardWrite: func(text string, sensitive bool) error {
			mu.Lock()
			defer mu.Unlock()
			clips = append(clips, recordedClip{text: text, sensitive: sensitive})
			return nil
		},
		clipboardScheduleClear: func(_ string, after time.Duration) error {
			mu.Lock()
			defer mu.Unlock()
			clears = append(clears, after)
			return nil
		},
		nowFunc: func() time.Time { return now },
	}
	for _, fn := range extra {
		fn(&opts)
	}
	m := newModel(entries, opts)
	return m, &clips, &clears, &now
}

func keyChar(r rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: r, Text: string(r)}
}

func keySpecial(code rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: code}
}

func TestLayoutGeometryAndResize(t *testing.T) {
	m, _, _, _ := makeTestModel(sampleEntries())

	sizes := [][2]int{{80, 24}, {140, 40}, {40, 12}}
	for _, sz := range sizes {
		next, _ := m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		m = next.(model)

		v := m.View()
		if !v.AltScreen {
			t.Fatalf("expected AltScreen=true")
		}
		if w := lipgloss.Width(v.Content); w > sz[0] {
			t.Fatalf("%dx%d: rendered width %d exceeds %d", sz[0], sz[1], w, sz[0])
		}
		if h := lipgloss.Height(v.Content); h > sz[1] {
			t.Fatalf("%dx%d: rendered height %d exceeds %d", sz[0], sz[1], h, sz[1])
		}

		// Toggle full help (?) and verify layout still stays within terminal bounds.
		next, _ = m.Update(keyChar('?'))
		m = next.(model)
		vHelp := m.View()
		if w := lipgloss.Width(vHelp.Content); w > sz[0] {
			t.Fatalf("%dx%d (help): rendered width %d exceeds %d", sz[0], sz[1], w, sz[0])
		}
		if h := lipgloss.Height(vHelp.Content); h > sz[1] {
			t.Fatalf("%dx%d (help): rendered height %d exceeds %d", sz[0], sz[1], h, sz[1])
		}
		next, _ = m.Update(keyChar('?'))
		m = next.(model)
	}

	// Too small terminal shows graceful message without panic.
	next, _ := m.Update(tea.WindowSizeMsg{Width: 30, Height: 10})
	m = next.(model)
	v := m.View()
	if !strings.Contains(ansi.Strip(v.Content), "Terminal too small") {
		t.Fatalf("expected too-small warning, got:\n%s", ansi.Strip(v.Content))
	}
}

func TestSearchFocusCursorAndPaneCycling(t *testing.T) {
	m, _, _, _ := makeTestModel(sampleEntries())
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = next.(model)

	// '/' focuses search and places real cursor inside search pane.
	next, _ = m.Update(keyChar('/'))
	m = next.(model)
	if m.focus != focusSearch {
		t.Fatalf("expected focusSearch, got %v", m.focus)
	}
	v := m.View()
	if v.Cursor == nil || !m.searchRect.contains(v.Cursor.X, v.Cursor.Y) {
		t.Fatalf("expected non-nil cursor inside searchRect %+v, got %+v", m.searchRect, v.Cursor)
	}

	// Typing "gh" narrows list to GitHub entry.
	for _, r := range "gh" {
		next, _ = m.Update(keyChar(r))
		m = next.(model)
	}
	if len(m.visible) != 1 || m.visible[0].UUID != "uuid-2" {
		t.Fatalf("expected 1 match uuid-2, got %+v", m.visible)
	}

	// Enter returns focus to list.
	next, _ = m.Update(keySpecial(tea.KeyEnter))
	m = next.(model)
	if m.focus != focusList {
		t.Fatalf("expected focusList after Enter, got %v", m.focus)
	}
	if m.View().Cursor != nil {
		t.Fatalf("expected nil cursor when search is unfocused")
	}

	// Esc clears non-empty search first without quitting; second Esc quits.
	next, cmd := m.Update(keySpecial(tea.KeyEscape))
	m = next.(model)
	if cmd != nil {
		if _, ok := cmd().(tea.QuitMsg); ok {
			t.Fatalf("first Esc with active search should clear search, not quit")
		}
	}
	if m.search.Value() != "" || len(m.visible) != 2 {
		t.Fatalf("expected search cleared and 2 visible entries, got %q (%d)", m.search.Value(), len(m.visible))
	}
	_, cmd = m.Update(keySpecial(tea.KeyEscape))
	if cmd == nil {
		t.Fatalf("expected quit cmd on second Esc")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected QuitMsg on second Esc")
	}

	// Tab / Shift+Tab cycles all 3 panes cleanly.
	for _, want := range []focusPane{focusDetail, focusSearch, focusList} {
		next, _ = m.Update(keySpecial(tea.KeyTab))
		m = next.(model)
		if m.focus != want {
			t.Fatalf("Tab focus = %v, want %v", m.focus, want)
		}
	}
	for _, want := range []focusPane{focusSearch, focusDetail, focusList} {
		next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
		m = next.(model)
		if m.focus != want {
			t.Fatalf("Shift+Tab focus = %v, want %v", m.focus, want)
		}
	}
}

func TestVimNavigationCopyAndBlurRemask(t *testing.T) {
	m, clips, clears, now := makeTestModel(sampleEntries())
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = next.(model)

	// j moves down to uuid-2, k moves back up to uuid-1.
	next, _ = m.Update(keyChar('j'))
	m = next.(model)
	if cur := m.selectedEntry(); cur == nil || cur.UUID != "uuid-2" {
		t.Fatalf("after j expected uuid-2, got %+v", cur)
	}
	next, _ = m.Update(keyChar('k'))
	m = next.(model)
	if cur := m.selectedEntry(); cur == nil || cur.UUID != "uuid-1" {
		t.Fatalf("after k expected uuid-1, got %+v", cur)
	}
	next, _ = m.Update(keyChar('j'))
	m = next.(model)

	// s copies SSH public key (non-sensitive), p copies password (sensitive + clear schedule),
	// u copies username, t computes and copies TOTP.
	for _, k := range []rune{'s', 'p', 'u', 't'} {
		next, cmd := m.Update(keyChar(k))
		m = next.(model)
		if cmd == nil {
			t.Fatalf("key %q returned nil cmd", k)
		}
		resMsg := cmd()
		next, _ = m.Update(resMsg)
		m = next.(model)
	}

	if len(*clips) != 4 {
		t.Fatalf("expected 4 clipboard writes, got %d (%+v)", len(*clips), *clips)
	}
	if !strings.HasPrefix((*clips)[0].text, "ssh-ed25519 ") || (*clips)[0].sensitive {
		t.Errorf("ssh clip mismatch: %+v", (*clips)[0])
	}
	if (*clips)[1].text != "gh-pw" || !(*clips)[1].sensitive {
		t.Errorf("password clip mismatch: %+v", (*clips)[1])
	}
	if (*clips)[2].text != "git" || (*clips)[2].sensitive {
		t.Errorf("username clip mismatch: %+v", (*clips)[2])
	}
	wantTOTP, _ := enpass.ComputeTOTP("JBSWY3DPEHPK3PXP", *now)
	if (*clips)[3].text != wantTOTP || !(*clips)[3].sensitive {
		t.Errorf("totp clip mismatch: got %+v want %q", (*clips)[3], wantTOTP)
	}
	if len(*clears) != 2 {
		t.Errorf("expected 2 sensitive clear schedules (pass + totp), got %d", len(*clears))
	}

	// r reveals secrets; BlurMsg hides them again.
	next, _ = m.Update(keyChar('r'))
	m = next.(model)
	if !m.revealSecrets || !strings.Contains(m.detail.GetContent(), "gh-pw") {
		t.Fatalf("expected secrets revealed in detail")
	}
	next, _ = m.Update(tea.BlurMsg{})
	m = next.(model)
	if m.revealSecrets || strings.Contains(m.detail.GetContent(), "gh-pw") {
		t.Fatalf("expected secrets masked after BlurMsg")
	}
}

func TestTrashConfirmationModalAndRestore(t *testing.T) {
	var trashedUUID, restoredUUID string
	m, _, _, _ := makeTestModel(sampleEntries(), func(o *Options) {
		o.IncludeTrashed = true
		o.OnTrash = func(id string) error {
			trashedUUID = id
			return nil
		}
		o.OnRestore = func(id string) error {
			restoredUUID = id
			return nil
		}
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = next.(model)

	// d opens modal without immediately calling OnTrash; n cancels.
	next, _ = m.Update(keyChar('d'))
	m = next.(model)
	if m.confirmTrash == nil || trashedUUID != "" {
		t.Fatalf("expected confirmation modal open without trashing")
	}
	if !strings.Contains(ansi.Strip(m.View().Content), "Confirm Trash") {
		t.Fatalf("expected modal text in View")
	}
	next, _ = m.Update(keyChar('n'))
	m = next.(model)
	if m.confirmTrash != nil || trashedUUID != "" {
		t.Fatalf("expected modal cancelled cleanly")
	}

	// d -> y confirms trash async command.
	next, _ = m.Update(keyChar('d'))
	m = next.(model)
	next, cmd := m.Update(keyChar('y'))
	m = next.(model)
	if cmd == nil {
		t.Fatalf("expected async trash cmd")
	}
	next, _ = m.Update(cmd())
	m = next.(model)
	if trashedUUID != "uuid-1" {
		t.Fatalf("trashedUUID = %q, want uuid-1", trashedUUID)
	}
	if !m.selectedEntry().Trashed {
		t.Fatalf("expected uuid-1 marked trashed")
	}

	// R restores trashed item.
	next, cmd = m.Update(keyChar('R'))
	m = next.(model)
	if cmd == nil {
		t.Fatalf("expected async restore cmd")
	}
	next, _ = m.Update(cmd())
	m = next.(model)
	if restoredUUID != "uuid-1" || m.selectedEntry().Trashed {
		t.Fatalf("expected uuid-1 restored cleanly")
	}
}

func TestTickerSingleFlightAndClipboardCountdown(t *testing.T) {
	m, _, _, now := makeTestModel(sampleEntries())
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = next.(model)

	// First entry has no TOTP and no clipboard clear active -> Init() should not arm ticker.
	if m.needsTick() {
		t.Fatalf("expected needsTick() == false on non-TOTP entry without countdown")
	}

	// Copy password -> arms single ticker.
	next, cmd := m.Update(keyChar('p'))
	m = next.(model)
	next, tickCmd := m.Update(cmd())
	m = next.(model)
	if tickCmd == nil || !m.tickActive || m.tickGen != 1 {
		t.Fatalf("expected tickActive=true tickGen=1, got active=%v gen=%d", m.tickActive, m.tickGen)
	}

	// Selecting TOTP entry while ticker already active must NOT increment tickGen or spawn duplicate chain.
	next, extraCmd := m.Update(keyChar('j'))
	m = next.(model)
	if m.tickGen != 1 {
		t.Fatalf("expected tickGen to stay 1 (single-flight), got %d", m.tickGen)
	}
	_ = extraCmd

	// Stale tick generation is ignored.
	next, staleFollow := m.Update(tickMsg{gen: 999})
	m = next.(model)
	if staleFollow != nil {
		t.Fatalf("expected stale tick generation to be ignored")
	}

	// Advance clock past deadline -> countdown clears cleanly.
	*now = now.Add(50 * time.Second)
	next, _ = m.Update(tickMsg{gen: 1})
	m = next.(model)
	if !m.clearDeadline.IsZero() || m.statusText != "Clipboard cleared" {
		t.Fatalf("expected clipboard cleared, got deadline=%v status=%q", m.clearDeadline, m.statusText)
	}
}

func TestMouseRoutingAndANSIInjectionDefense(t *testing.T) {
	evil := Entry{
		UUID:     "uuid-evil",
		Title:    "Evil\x1b]52;c;ZXZpbA==\x07\x1b[31mTitle",
		Subtitle: "sub\nline\x07",
		Category: "login",
		Tags:     []string{"\x1b[33mtag"},
		Note:     "line1\n\x1b]0;pwned\x07line2",
		Fields: []Field{
			{Type: "username", Label: "User\x1b[31m", Value: "bob\x1b]52;c;Yg==\x07"},
		},
	}
	entries := append(sampleEntries(), evil)
	m, _, _, _ := makeTestModel(entries)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = next.(model)

	// Wheel over left pane moves selection; detail scroll remains at top.
	next, _ = m.Update(tea.MouseWheelMsg{X: m.leftRect.x + 2, Y: m.leftRect.y + 2, Button: tea.MouseWheelDown})
	m = next.(model)
	if m.list.Index() != 1 || m.detail.YOffset() != 0 {
		t.Fatalf("left wheel should move list without scrolling detail: idx=%d yoff=%d", m.list.Index(), m.detail.YOffset())
	}

	// Left-click selects row 0 (Alpha Login), reveal notes, then wheel over right pane scrolls detail.
	next, _ = m.Update(tea.MouseClickMsg{X: m.leftRect.x + 2, Y: m.leftRect.y + 1, Button: tea.MouseLeft})
	m = next.(model)
	next, _ = m.Update(keyChar('r'))
	m = next.(model)
	next, _ = m.Update(tea.MouseWheelMsg{X: m.rightRect.x + 2, Y: m.rightRect.y + 2, Button: tea.MouseWheelDown})
	m = next.(model)
	if m.list.Index() != 0 || m.detail.YOffset() == 0 {
		t.Fatalf("right wheel should scroll detail without moving list: idx=%d yoff=%d", m.list.Index(), m.detail.YOffset())
	}

	// Select Evil entry (sorted to index 1 alphabetically), reveal, and ensure zero injected OSC / title / SGR leakage.
	m.list.Select(1)
	m.revealSecrets = true
	m.refreshDetail(true)
	rendered := m.View().Content
	if strings.Contains(rendered, "\x1b]52;") || strings.Contains(rendered, "\x1b]0;") || strings.Contains(rendered, "pwned") {
		t.Fatalf("raw OSC sequence leaked into rendered View:\n%q", rendered)
	}
	stripped := ansi.Strip(rendered)
	if !strings.Contains(stripped, "EvilTitle") || !strings.Contains(stripped, "bob") || !strings.Contains(stripped, "line2") {
		t.Fatalf("expected sanitized text in rendered view:\n%s", stripped)
	}

	// Light/dark BackgroundColorMsg updates theme cleanly.
	next, _ = m.Update(tea.BackgroundColorMsg{})
	m = next.(model)
	_ = m.View()
}

func TestHeadlessProgramEndToEnd(t *testing.T) {
	m, clips, _, _ := makeTestModel(sampleEntries())
	in := strings.NewReader("jrpq")
	var out bytes.Buffer

	p := tea.NewProgram(
		m,
		tea.WithInput(in),
		tea.WithOutput(&out),
		tea.WithWindowSize(100, 30),
		tea.WithColorProfile(colorprofile.Ascii),
		tea.WithoutSignals(),
	)
	finalModel, err := p.Run()
	if err != nil {
		t.Fatalf("headless Program.Run failed: %v", err)
	}
	fm := finalModel.(model)
	if cur := fm.selectedEntry(); cur == nil || cur.UUID != "uuid-2" {
		t.Fatalf("expected final selection uuid-2, got %+v", cur)
	}
	if !fm.revealSecrets {
		t.Fatalf("expected revealSecrets=true in final model")
	}
	if len(*clips) != 1 || (*clips)[0].text != "gh-pw" {
		t.Fatalf("expected gh-pw copied during headless run, got %+v", *clips)
	}
	if out.Len() == 0 {
		t.Fatalf("expected non-empty rendered output buffer")
	}
}
