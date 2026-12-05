package tui

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
	"github.com/hazcod/enpass-cli/pkg/sshagent"
)

func sampleSSHStatus() sshagent.ControlResponse {
	return sshagent.ControlResponse{
		OK:           true,
		Locked:       false,
		ApprovalMode: sshagent.ApprovalPerApp,
		AutoLock:     "4h0m0s",
		AutoLockIn:   3600,
		Uptime:       "12m0s",
		EventSeq:     5,
		KeyCount:     2,
		Keys: []sshagent.StatusKeySummary{
			{
				Vault:       "TestVault",
				ItemUUID:    "k1",
				Title:       "GitHub",
				KeyType:     "ssh-ed25519",
				Fingerprint: "SHA256:AAAA1111",
				Comment:     "GitHub",
				PublicKey:   "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockGitHubKey1111111111111111111111111111",
				Tags:        []string{"ssh"},
				Bookmarks: []sshagent.StatusBookmarkSummary{
					{Aliases: []string{"github.com"}, User: "git"},
					{Aliases: []string{"*.example.com"}, User: "alice"},
				},
			},
			{
				Vault:       "WorkVault",
				ItemUUID:    "k2",
				Title:       "MultiBox",
				KeyType:     "ecdsa-sha2-nistp256",
				Fingerprint: "SHA256:BBBB2222",
				Comment:     "MultiBox",
				PublicKey:   "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockMultiBoxKey222222222222222222222222222",
				Tags:        []string{"ssh", "prod"},
				Bookmarks: []sshagent.StatusBookmarkSummary{
					{Aliases: []string{"box-a.internal", "box-b.internal"}, User: "ops", Port: 2222},
				},
			},
		},
		Approvals: []sshagent.ApprovalSummary{
			{
				Fingerprint:  "SHA256:AAAA1111",
				KeyTitle:     "GitHub",
				Scope:        "app:/Applications/Ghostty.app:123",
				DisplayScope: "Ghostty.app",
				UntilLock:    true,
			},
		},
		RecentEvents: []sshagent.AuditEntry{
			{
				Timestamp: time.Unix(1700000000, 0),
				KeyTitle:  "GitHub",
				KeyFP:     "SHA256:AAAA1111",
				Caller:    "git -> ssh",
				Allowed:   true,
			},
			{
				Timestamp: time.Unix(1700000050, 0),
				KeyTitle:  "MultiBox",
				KeyFP:     "SHA256:BBBB2222",
				Caller:    "evil\x1b]52;c;ZXZpbA==\x07\x1b[31mterm",
				Forwarded: true,
				Allowed:   false,
				Reason:    "denied\x1b]0;pwned\x07 by user",
			},
		},
	}
}

type sshHarness struct {
	mu      sync.Mutex
	resp    sshagent.ControlResponse
	offline bool
	clips   []string
	actions []sshagent.ControlRequest
	synced  int
	sshHost string
}

func makeSSHTestModel(extra ...func(*SSHUIOptions, *sshHarness)) (sshModel, *sshHarness) {
	h := &sshHarness{resp: sampleSSHStatus()}
	opts := SSHUIOptions{
		SocketPath:  "/tmp/test-agent.sock",
		ControlPath: "/tmp/test-agent-ctl.sock",
		SSHDir:      "/tmp/nonexistent-ssh",
		ConfigRules: []sshagent.KeyRuleConfig{
			{Item: "MultiBox", Hosts: []string{"bastion.internal"}, User: "admin"},
		},
		FetchStatus: func() (sshagent.ControlResponse, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.offline {
				return sshagent.ControlResponse{}, errors.New("connection refused")
			}
			return h.resp, nil
		},
		SendAction: func(req sshagent.ControlRequest) (sshagent.ControlResponse, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.actions = append(h.actions, req)
			switch req.Action {
			case "lock":
				h.resp.Locked = true
				h.resp.Approvals = nil
			case "reload":
				h.resp.Locked = false
			case "revoke-approval":
				h.resp.Approvals = nil
			case "clear-approvals":
				h.resp.Approvals = nil
			}
			return h.resp, nil
		},
		RunDoctor: func() []DoctorCheck {
			return []DoctorCheck{
				{Name: "Socket", Status: DoctorOK, Detail: "Socket ok"},
				{Name: "Signing", Status: DoctorWarn, Detail: "Test warning", Hint: "Run ssh-git-setup"},
			}
		},
		ReadSSHConfig: func() (string, error) {
			return "Host github.com\n    User git\n    Title\x1b[31mInject\n", nil
		},
		ReadGitSignKey: func() string {
			return "key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockGitHubKey1111111111111111111111111111 GitHub"
		},
		SyncConfig: func(_ sshagent.ControlResponse) (string, int, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.synced++
			return "/tmp/enpass/config", 2, nil
		},
		clipboardWrite: func(text string) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.clips = append(h.clips, text)
			return nil
		},
		sshExecCmd: func(alias string) (*exec.Cmd, error) {
			h.mu.Lock()
			h.sshHost = alias
			h.mu.Unlock()
			return exec.Command("true"), nil
		},
	}
	for _, fn := range extra {
		fn(&opts, h)
	}
	m := newSSHModel(opts)
	// Seed initial async messages synchronously for unit tests.
	for _, cmd := range []tea.Cmd{m.fetchStatusCmd(), m.fetchDoctorCmd(), m.fetchConfigCmd(), m.fetchGitSignCmd()} {
		if cmd != nil {
			next, _ := m.Update(cmd())
			m = next.(sshModel)
		}
	}
	return m, h
}

func runSSHCmd(m sshModel, cmd tea.Cmd) sshModel {
	if cmd == nil {
		return m
	}
	msg := cmd()
	switch v := msg.(type) {
	case nil, spinner.TickMsg:
		return m
	case tea.BatchMsg:
		for _, sub := range v {
			m = runSSHCmd(m, sub)
		}
		return m
	default:
		next, _ := m.Update(msg)
		return next.(sshModel)
	}
}

func TestSSHUILayoutGeometryAllTabs(t *testing.T) {
	m, _ := makeSSHTestModel()
	sizes := [][2]int{{40, 12}, {80, 24}, {140, 40}}

	for _, sz := range sizes {
		next, _ := m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		m = next.(sshModel)

		for _, tabKey := range []rune{'1', '2', '3', '4'} {
			next, _ = m.Update(keyChar(tabKey))
			m = next.(sshModel)

			v := m.View()
			if !v.AltScreen {
				t.Fatalf("expected AltScreen=true")
			}
			if w := lipgloss.Width(v.Content); w > sz[0] {
				t.Fatalf("%dx%d tab %c: width %d exceeds %d", sz[0], sz[1], tabKey, w, sz[0])
			}
			if h := lipgloss.Height(v.Content); h > sz[1] {
				t.Fatalf("%dx%d tab %c: height %d exceeds %d", sz[0], sz[1], tabKey, h, sz[1])
			}

			// Expanded help must also stay within terminal bounds.
			next, _ = m.Update(keyChar('?'))
			m = next.(sshModel)
			vh := m.View()
			if w := lipgloss.Width(vh.Content); w > sz[0] {
				t.Fatalf("%dx%d tab %c (help): width %d exceeds %d", sz[0], sz[1], tabKey, w, sz[0])
			}
			if h := lipgloss.Height(vh.Content); h > sz[1] {
				t.Fatalf("%dx%d tab %c (help): height %d exceeds %d", sz[0], sz[1], tabKey, h, sz[1])
			}
			next, _ = m.Update(keyChar('?'))
			m = next.(sshModel)
		}
	}

	next, _ := m.Update(tea.WindowSizeMsg{Width: 30, Height: 10})
	m = next.(sshModel)
	if !strings.Contains(ansi.Strip(m.View().Content), "Terminal too small") {
		t.Fatalf("expected too-small warning")
	}
}

func TestSSHUIKeysActionsCopyFilterAndConnect(t *testing.T) {
	m, h := makeSSHTestModel()
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	m = next.(sshModel)

	// Git signing badge should appear on GitHub key (row 0).
	stripped := ansi.Strip(m.View().Content)
	if !strings.Contains(stripped, "UNLOCKED") || !strings.Contains(stripped, "[GIT SIGNING KEY]") {
		t.Fatalf("expected UNLOCKED + [GIT SIGNING KEY] badge in view:\n%s", stripped)
	}

	// Copy public key (c) & fingerprint (f).
	for _, k := range []rune{'c', 'f'} {
		next, cmd := m.Update(keyChar(k))
		m = next.(sshModel)
		if cmd == nil {
			t.Fatalf("key %c returned nil cmd", k)
		}
		next, _ = m.Update(cmd())
		m = next.(sshModel)
	}
	if len(h.clips) != 2 || !strings.HasPrefix(h.clips[0], "ssh-ed25519 ") || h.clips[1] != "SHA256:AAAA1111" {
		t.Fatalf("unexpected copied values: %+v", h.clips)
	}

	// Connect (o) on GitHub filters out wildcard *.example.com and connects directly to github.com.
	next, cmd := m.Update(keyChar('o'))
	m = next.(sshModel)
	if cmd == nil || m.modal != modalNone || h.sshHost != "github.com" {
		t.Fatalf("expected direct ssh launch to github.com, modal=%v host=%q cmdNil=%v", m.modal, h.sshHost, cmd == nil)
	}
	next, _ = m.Update(sshExecDoneMsg{alias: "github.com"})
	m = next.(sshModel)
	if m.pollPaused {
		t.Fatalf("expected pollPaused=false after sshExecDoneMsg")
	}

	// Connect (o) on MultiBox (has box-a.internal, box-b.internal, and rule bastion.internal) opens picker modal.
	next, _ = m.Update(keyChar('j'))
	m = next.(sshModel)
	next, _ = m.Update(keyChar('o'))
	m = next.(sshModel)
	if m.modal != modalSSHPicker || len(m.pickerItems) != 3 {
		t.Fatalf("expected modalSSHPicker with 3 aliases, got modal=%v items=%v", m.modal, m.pickerItems)
	}
	// Select entry '2' (bastion.internal rule comes first, then box-a.internal, box-b.internal) -> launches box-a.internal.
	next, cmd = m.Update(keyChar('2'))
	m = next.(sshModel)
	if cmd == nil || h.sshHost != "box-a.internal" || m.modal != modalNone {
		t.Fatalf("expected picker selection '2' to launch box-a.internal, got host=%q modal=%v", h.sshHost, m.modal)
	}
	m.pollPaused = false

	// Safe alias validation rejects dangerous/wildcard tokens.
	for _, bad := range []string{"", "*.example.com", "host?", "-oProxyCommand=id", "bad host", "x\ny"} {
		if isConnectableAlias(bad) {
			t.Errorf("isConnectableAlias(%q) = true, want false", bad)
		}
	}

	// Search filter '/' focuses filter with cursor and filters list.
	next, _ = m.Update(keyChar('/'))
	m = next.(sshModel)
	if !m.filterActive || m.View().Cursor == nil {
		t.Fatalf("expected filter active with non-nil Cursor")
	}
	for _, r := range "Git" {
		next, _ = m.Update(keyChar(r))
		m = next.(sshModel)
	}
	if len(m.list.Items()) != 1 {
		t.Fatalf("expected 1 filtered key matching Git, got %d", len(m.list.Items()))
	}
	next, _ = m.Update(keySpecial(tea.KeyEscape))
	m = next.(sshModel)
	if m.filterActive || m.filter.Value() != "" || len(m.list.Items()) != 2 {
		t.Fatalf("expected Esc to clear filter and restore 2 keys")
	}
}

func TestSSHUIModalsControlsActivityAndSanitization(t *testing.T) {
	m, h := makeSSHTestModel()
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	m = next.(sshModel)

	// Switch to Activity tab (2), check ANSI injection sanitization and filter cycle 'a'.
	next, _ = m.Update(keyChar('2'))
	m = next.(sshModel)
	rendered := m.View().Content
	if strings.Contains(rendered, "\x1b]52;") || strings.Contains(rendered, "\x1b]0;") || strings.Contains(rendered, "pwned") {
		t.Fatalf("raw OSC sequence leaked into Activity View:\n%q", rendered)
	}
	if len(m.list.Items()) != 2 {
		t.Fatalf("expected 2 audit items in All mode, got %d", len(m.list.Items()))
	}
	next, _ = m.Update(keyChar('a'))
	m = next.(sshModel)
	if m.activityMode != activityDenied || len(m.list.Items()) != 1 {
		t.Fatalf("expected 1 item in Denied mode, got %d", len(m.list.Items()))
	}

	// Switch to Approvals tab (3), revoke via x -> y.
	next, _ = m.Update(keyChar('3'))
	m = next.(sshModel)
	next, _ = m.Update(keyChar('x'))
	m = next.(sshModel)
	if m.modal != modalRevokeOne {
		t.Fatalf("expected modalRevokeOne, got %v", m.modal)
	}
	next, cmd := m.Update(keyChar('y'))
	m = next.(sshModel)
	if cmd == nil {
		t.Fatalf("expected revoke action cmd")
	}
	m = runSSHCmd(m, cmd)
	if len(m.status.Approvals) != 0 || len(h.actions) == 0 || h.actions[len(h.actions)-1].Action != "revoke-approval" {
		t.Fatalf("expected approval revoked, actions=%+v", h.actions)
	}

	// Sync config (S) & Lock (L -> y) & Reload (R).
	next, cmd = m.Update(keyChar('S'))
	m = runSSHCmd(next.(sshModel), cmd)
	if h.synced != 1 {
		t.Fatalf("expected synced=1, got %d", h.synced)
	}

	next, _ = m.Update(keyChar('L'))
	m = next.(sshModel)
	if m.modal != modalLock {
		t.Fatalf("expected modalLock, got %v", m.modal)
	}
	next, cmd = m.Update(keyChar('y'))
	m = runSSHCmd(next.(sshModel), cmd)
	if !m.status.Locked || !strings.Contains(ansi.Strip(m.View().Content), "LOCKED") {
		t.Fatalf("expected LOCKED status after lock confirm")
	}

	next, cmd = m.Update(keyChar('R'))
	m = runSSHCmd(next.(sshModel), cmd)
	if m.status.Locked {
		t.Fatalf("expected UNLOCKED after reload")
	}

	// Single-flight poll guard drops overlapping pollTickMsg while pollInFlight=true.
	m.pollInFlight = true
	next, pollCmd := m.Update(sshPollTickMsg{})
	m = next.(sshModel)
	if pollCmd != nil {
		t.Fatalf("expected pollTickMsg while pollInFlight=true to return nil cmd")
	}
}

func TestSSHUIOfflineAndHeadlessProgram(t *testing.T) {
	var fetchCalls atomic.Int32
	fetched := make(chan struct{})
	var closeOnce sync.Once

	m, h := makeSSHTestModel(func(o *SSHUIOptions, _ *sshHarness) {
		orig := o.FetchStatus
		o.FetchStatus = func() (sshagent.ControlResponse, error) {
			fetchCalls.Add(1)
			resp, err := orig()
			closeOnce.Do(func() { close(fetched) })
			return resp, err
		}
	})
	h.mu.Lock()
	h.offline = true
	h.mu.Unlock()

	pr, pw := io.Pipe()
	go func() {
		<-fetched
		// Give the event loop a moment to process sshStatusResultMsg before quitting.
		time.Sleep(20 * time.Millisecond)
		_, _ = pw.Write([]byte("4q"))
		_ = pw.Close()
	}()

	var out bytes.Buffer
	p := tea.NewProgram(
		m,
		tea.WithInput(pr),
		tea.WithOutput(&out),
		tea.WithWindowSize(100, 30),
		tea.WithColorProfile(colorprofile.Ascii),
		tea.WithoutSignals(),
	)
	finalModel, err := p.Run()
	if err != nil {
		t.Fatalf("headless Run failed: %v", err)
	}
	fm := finalModel.(sshModel)
	if !fm.offline || fm.tab != tabDoctor {
		t.Fatalf("expected offline=true tabDoctor, got offline=%v tab=%v", fm.offline, fm.tab)
	}
	if fetchCalls.Load() < 1 || out.Len() == 0 {
		t.Fatalf("expected status fetch and non-empty output")
	}
}
