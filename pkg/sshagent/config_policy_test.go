package sshagent

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type stubPrompter struct {
	calls atomic.Int32
	delay time.Duration
	err   error
}

func (s *stubPrompter) Approve(_ ApprovalRequest) error {
	s.calls.Add(1)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.err
}

func TestParseConfig_And_ApplyKeyRules(t *testing.T) {
	tomlData := []byte(`
socket = "~/.enpass-cli/test.sock"
auto_lock = "2h"
approval = "per-app"
approval_ttl = "30m"

[[vaults]]
name = "Personal"
path = "~/Vaults/personal"
unlock = "biometric"

[[vaults]]
name = "Work"
path = "~/Vaults/work"

[[ssh-keys]]
item = "Deploy Key"
vault = "Work"

[[ssh-keys]]
tag = "ssh"
vault = "Personal"
`)

	cfg, err := ParseConfig(tomlData)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if d, _ := cfg.AutoLockDuration(); d != 2*time.Hour {
		t.Fatalf("auto_lock = %v, want 2h", d)
	}
	if d, _ := cfg.ApprovalTTLDuration(); d != 30*time.Minute {
		t.Fatalf("approval_ttl = %v, want 30m", d)
	}
	if len(cfg.Vaults) != 2 || len(cfg.SSHKeys) != 2 {
		t.Fatalf("unexpected vaults/rules count: %d / %d", len(cfg.Vaults), len(cfg.SSHKeys))
	}

	keys := []LoadedKey{
		{PublicKeyInfo: PublicKeyInfo{VaultName: "Personal", ItemTitle: "Personal Key", Fingerprint: "fp1", Tags: []string{"ssh"}, CreatedAt: 100}},
		{PublicKeyInfo: PublicKeyInfo{VaultName: "Work", ItemTitle: "Deploy Key", Fingerprint: "fp2", CreatedAt: 200}},
		{PublicKeyInfo: PublicKeyInfo{VaultName: "Personal", ItemTitle: "Untagged", Fingerprint: "fp3", CreatedAt: 50}},
	}

	ordered := ApplyKeyRules(keys, cfg.SSHKeys)
	if len(ordered) != 2 {
		t.Fatalf("expected 2 matched keys, got %d", len(ordered))
	}
	if ordered[0].ItemTitle != "Deploy Key" || ordered[1].ItemTitle != "Personal Key" {
		t.Fatalf("unexpected key order: [%s, %s]", ordered[0].ItemTitle, ordered[1].ItemTitle)
	}
}

func TestPolicyEngine_Modes_TTL_And_Concurrency(t *testing.T) {
	now := time.Now()
	prompter := &stubPrompter{delay: 30 * time.Millisecond}
	p := NewPolicyEngine(ApprovalPerApp, 10*time.Minute, prompter)
	p.now = func() time.Time { return now }

	req := ApprovalRequest{
		Key:  PublicKeyInfo{ItemTitle: "GitHub", Fingerprint: "SHA256:abc"},
		Peer: PeerInfo{PID: 123, AppName: "iTerm2", AppStartTime: 999},
	}

	// Two concurrent requests for the same (key, app) should only prompt once.
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p.Authorize(req); err != nil {
				t.Errorf("Authorize failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := prompter.calls.Load(); got != 1 {
		t.Fatalf("expected 1 prompt for concurrent identical requests, got %d", got)
	}

	// Advance past TTL -> must prompt again.
	now = now.Add(11 * time.Minute)
	if err := p.Authorize(req); err != nil {
		t.Fatalf("Authorize after TTL failed: %v", err)
	}
	if got := prompter.calls.Load(); got != 2 {
		t.Fatalf("expected 2 prompts after TTL expiry, got %d", got)
	}

	// Forwarded request must ALWAYS prompt even when local app is cached.
	fwdReq := req
	fwdReq.Forwarded = true
	if err := p.Authorize(fwdReq); err != nil {
		t.Fatalf("Authorize forwarded failed: %v", err)
	}
	if got := prompter.calls.Load(); got != 3 {
		t.Fatalf("expected 3 prompts after forwarded request, got %d", got)
	}

	// Clear() wipes cache -> next local request prompts again.
	p.Clear()
	if err := p.Authorize(req); err != nil {
		t.Fatalf("Authorize after Clear failed: %v", err)
	}
	if got := prompter.calls.Load(); got != 4 {
		t.Fatalf("expected 4 prompts after Clear, got %d", got)
	}

	// Denied prompt propagates error.
	denyPrompter := &stubPrompter{err: errors.New("denied")}
	pDeny := NewPolicyEngine(ApprovalPerRequest, 0, denyPrompter)
	if err := pDeny.Authorize(req); err == nil {
		t.Fatal("expected denial error")
	}
}

func TestSessionBind_Verification_And_ForwardedLockRejection(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	sessionID := []byte("session-id-1234567890")
	sig, err := hostSigner.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}

	validPayload := ssh.Marshal(sessionBindWire{
		HostKey:      hostSigner.PublicKey().Marshal(),
		SessionID:    sessionID,
		Signature:    ssh.Marshal(sig),
		IsForwarding: true,
	})

	hop, err := ParseAndVerifySessionBind(validPayload)
	if err != nil {
		t.Fatalf("ParseAndVerifySessionBind valid: %v", err)
	}
	if !hop.IsForwarding || hop.Fingerprint != ssh.FingerprintSHA256(hostSigner.PublicKey()) {
		t.Fatalf("unexpected hop: %+v", hop)
	}

	// Tampered sessionID must fail verification.
	badPayload := ssh.Marshal(sessionBindWire{
		HostKey:      hostSigner.PublicKey().Marshal(),
		SessionID:    []byte("tampered-session"),
		Signature:    ssh.Marshal(sig),
		IsForwarding: true,
	})
	if _, err := ParseAndVerifySessionBind(badPayload); err == nil {
		t.Fatal("expected tampered session-bind payload to fail verification")
	}

	// Forwarded connAgent must reject Lock() and Unlock().
	backend := NewEnpassAgent(nil, AgentOptions{ApprovalMode: ApprovalNever})
	ca := backend.NewConnAgent(PeerInfo{PID: 1})
	if res, err := ca.Extension(extSessionBind, validPayload); err != nil || res != nil {
		t.Fatalf("Extension(session-bind) = (%v, %v), want (nil, nil)", res, err)
	}
	if err := ca.Lock(nil); err == nil {
		t.Fatal("expected Lock() to be rejected over a forwarded connection")
	}
	if err := ca.Unlock(nil); err == nil {
		t.Fatal("expected Unlock() to be rejected over a forwarded connection")
	}

	// Query extension must return non-empty wire reply starting with SSH_AGENT_SUCCESS (6).
	qRes, err := ca.Extension(extQuery, nil)
	if err != nil || len(qRes) == 0 || qRes[0] != agentSuccessByte {
		t.Fatalf("unexpected query extension reply: (%x, %v)", qRes, err)
	}
}

func TestInspectUnixPeer_Linux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux SO_PEERCRED test")
	}
	sock := filepath.Join(t.TempDir(), "peer.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan PeerInfo, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		p, _ := inspectUnixPeer(c)
		done <- p
	}()

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	peer := <-done
	if !peer.Verified {
		t.Fatal("expected Verified=true from SO_PEERCRED")
	}
	if peer.PID != os.Getpid() {
		t.Errorf("peer.PID = %d, want %d", peer.PID, os.Getpid())
	}
	if peer.UID != uint32(os.Getuid()) {
		t.Errorf("peer.UID = %d, want %d", peer.UID, os.Getuid())
	}
	if peer.ExePath == "" {
		t.Error("expected non-empty ExePath")
	}
}
