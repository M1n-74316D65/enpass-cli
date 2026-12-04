package sshagent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestPinentryAssuanParsingAndEscaping(t *testing.T) {
	escaped := escapeAssuan("Allow 100%\r\nfoo\x00bar")
	if escaped != "Allow 100%25%0D%0Afoobar" {
		t.Fatalf("escapeAssuan = %q", escaped)
	}

	allowOut := strings.Join([]string{
		"OK Pleased to meet you",
		"OK", // SETTITLE
		"OK", // SETDESC
		"OK", // SETOK
		"OK", // SETCANCEL
		"OK", // CONFIRM
		"OK closing connection",
	}, "\n") + "\n"
	if err := parsePinentryConfirmResponse(allowOut); err != nil {
		t.Fatalf("expected allow pinentry output to succeed, got: %v", err)
	}

	denyOut := strings.Join([]string{
		"OK Pleased to meet you",
		"OK",
		"OK",
		"OK",
		"OK",
		"ERR 83886179 Operation cancelled <Pinentry>",
		"OK closing connection",
	}, "\n") + "\n"
	if err := parsePinentryConfirmResponse(denyOut); err == nil {
		t.Fatal("expected denied pinentry output (with OK on SET*/BYE) to fail")
	}

	headlessOut := "OK Pleased to meet you\nOK\nOK\nOK\nOK\nERR 83886181 No pinentry\n"
	if err := parsePinentryConfirmResponse(headlessOut); err == nil {
		t.Fatal("expected headless pinentry error to fail")
	}
}

func TestSyncSSHConfig_InjectionPruningAndInclude(t *testing.T) {
	pemStr, _, fp, err := GenerateSSHKey("ed25519", "TestKey")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParsePrivateKey([]byte(pemStr), nil)
	if err != nil {
		t.Fatal(err)
	}

	baseKey := LoadedKey{
		PublicKeyInfo: PublicKeyInfo{
			VaultName:   "Work",
			ItemTitle:   "TestKey",
			Fingerprint: fp,
			Comment:     "Work/TestKey",
			PublicKey:   signer.PublicKey(),
		},
		Signer: signer,
	}

	sshDir := t.TempDir()
	// Reject newline/directive injection in Hosts, HostName, User, and port out of bounds.
	badRules := [][]KeyRuleConfig{
		{{Item: "TestKey", Hosts: []string{"evil\nProxyCommand id"}}},
		{{Item: "TestKey", Hosts: []string{"ok"}, HostName: "host\nLocalCommand id"}},
		{{Item: "TestKey", Hosts: []string{"ok"}, User: "git #comment"}},
		{{Item: "TestKey", Hosts: []string{"ok"}, Port: 70000}},
	}
	for i, rules := range badRules {
		if _, _, err := SyncSSHConfig([]LoadedKey{baseKey}, rules, "/tmp/agent.sock", sshDir); err == nil {
			t.Fatalf("case %d: expected SyncSSHConfig to reject unsafe rule %+v", i, rules)
		}
	}

	// Commented Include and post-Host Include in ~/.ssh/config must NOT suppress top-level Include insertion.
	mainCfg := filepath.Join(sshDir, "config")
	managedCfg := filepath.Join(sshDir, "enpass", "config")
	initialCfg := "# Include " + managedCfg + "\nHost foo\n    Include " + managedCfg + "\n"
	if err := os.WriteFile(mainCfg, []byte(initialCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant an orphan .pub file in keysDir to verify pruning.
	keysDir := filepath.Join(sshDir, "enpass", "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orphanPub := filepath.Join(keysDir, "orphan.pub")
	if err := os.WriteFile(orphanPub, []byte("ssh-ed25519 AAAA orphan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	goodRules := []KeyRuleConfig{{
		Item:     "TestKey",
		Hosts:    []string{"myhost"},
		HostName: "example.com",
		User:     "git",
		Port:     2222,
	}}
	if _, _, err := SyncSSHConfig([]LoadedKey{baseKey}, goodRules, "/tmp/agent.sock", sshDir); err != nil {
		t.Fatalf("SyncSSHConfig valid: %v", err)
	}
	if _, err := os.Stat(orphanPub); !os.IsNotExist(err) {
		t.Fatalf("expected orphan .pub file to be pruned, stat err=%v", err)
	}
	if runtime.GOOS != "windows" {
		entries, err := os.ReadDir(keysDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 {
			t.Fatalf("expected 1 synced .pub file, got %d", len(entries))
		}
		info, err := os.Stat(filepath.Join(keysDir, entries[0].Name()))
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected synced .pub file mode 0600, got %04o", perm)
		}
	}
	updatedMain, err := os.ReadFile(mainCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(updatedMain), "Include ") {
		t.Fatalf("expected top-level Include prepended before commented/conditional includes, got:\n%s", string(updatedMain))
	}
}

type blockingPrompter struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingPrompter) Approve(_ ApprovalRequest) error {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return nil
}

func TestAgent_LockWhilePrompting_And_ReloadWhileLocked(t *testing.T) {
	pemStr, _, fp, err := GenerateSSHKey("ed25519", "RaceKey")
	if err != nil {
		t.Fatal(err)
	}
	signer, zeroFn, err := parsePrivateKeyWithZero([]byte(pemStr), nil)
	if err != nil {
		t.Fatal(err)
	}

	key := LoadedKey{
		PublicKeyInfo: PublicKeyInfo{
			ItemTitle:   "RaceKey",
			KeyType:     signer.PublicKey().Type(),
			Fingerprint: fp,
			PublicKey:   signer.PublicKey(),
		},
		Signer:   signer,
		zeroFunc: zeroFn,
	}

	bp := &blockingPrompter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}

	reloadStarted := make(chan struct{})
	reloadRelease := make(chan struct{})

	backend := NewEnpassAgent([]LoadedKey{key}, AgentOptions{
		ApprovalMode:    ApprovalPerApp,
		CachePublicKeys: true,
		Prompter:        bp,
		ReloadFunc: func() ([]LoadedKey, bool, error) {
			close(reloadStarted)
			<-reloadRelease
			s2, z2, err := parsePrivateKeyWithZero([]byte(pemStr), nil)
			if err != nil {
				return nil, false, err
			}
			k2 := key
			k2.Signer = s2
			k2.zeroFunc = z2
			return []LoadedKey{k2}, true, nil
		},
	})
	// Disable reload during first Sign test by temporarily clearing reloadFunc.
	savedReload := backend.reloadFunc
	backend.reloadFunc = nil

	ca := backend.NewConnAgent(PeerInfo{PID: 100, AppName: "iTerm2", AppStartTime: 42})
	signDone := make(chan error, 1)
	go func() {
		_, err := ca.Sign(signer.PublicKey(), []byte("msg"))
		signDone <- err
	}()

	<-bp.started
	// Lock while prompt is open, then approve the prompt.
	backend.LockAgent()
	close(bp.release)

	if err := <-signDone; err == nil {
		t.Fatal("expected Sign to fail when agent was locked while prompt was open")
	}

	// Re-arm reload and verify reload-while-locked does NOT unlock the agent.
	s3, z3, err := parsePrivateKeyWithZero([]byte(pemStr), nil)
	if err != nil {
		t.Fatal(err)
	}
	var zeroCalled atomic.Bool
	k3 := key
	k3.Signer = s3
	k3.zeroFunc = func() {
		zeroCalled.Store(true)
		z3()
	}
	backend.SetKeys([]LoadedKey{k3})
	backend.mu.Lock()
	backend.reloadFunc = savedReload
	backend.mu.Unlock()

	reloadDone := make(chan struct{})
	go func() {
		backend.maybeReload()
		close(reloadDone)
	}()
	<-reloadStarted
	backend.LockAgent()
	close(reloadRelease)
	<-reloadDone

	if !backend.IsLocked() {
		t.Fatal("expected agent to remain locked when LockAgent raced with maybeReload")
	}

	if !zeroCalled.Load() {
		t.Fatal("expected LockAgent to invoke zeroFunc on loaded keys")
	}
}

func TestSessionBind_Transitions_HopCap_And_UserauthSessionID(t *testing.T) {
	pemStr, _, fp, err := GenerateSSHKey("ed25519", "BindKey")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParsePrivateKey([]byte(pemStr), nil)
	if err != nil {
		t.Fatal(err)
	}
	backend := NewEnpassAgent([]LoadedKey{{
		PublicKeyInfo: PublicKeyInfo{ItemTitle: "BindKey", Fingerprint: fp, PublicKey: signer.PublicKey()},
		Signer:        signer,
	}}, AgentOptions{ApprovalMode: ApprovalNever})

	makeBind := func(sid []byte, forwarding bool) []byte {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		hs, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := hs.Sign(rand.Reader, sid)
		if err != nil {
			t.Fatal(err)
		}
		return ssh.Marshal(sessionBindWire{
			HostKey:      hs.PublicKey().Marshal(),
			SessionID:    sid,
			Signature:    ssh.Marshal(sig),
			IsForwarding: forwarding,
		})
	}

	// Non-forwarding bind cannot be followed by another bind, and userauth session ID must match.
	sidA := []byte("session-id-A-1234")
	sidB := []byte("session-id-B-5678")
	ca1 := backend.NewConnAgent(PeerInfo{PID: 1})
	if _, err := ca1.Extension(extSessionBind, makeBind(sidA, false)); err != nil {
		t.Fatalf("first non-forwarding bind failed: %v", err)
	}
	if _, err := ca1.Extension(extSessionBind, makeBind(sidB, true)); err == nil {
		t.Fatal("expected error extending non-forwarding bound session")
	}

	buildUserauth := func(sid []byte) []byte {
		var out []byte
		appendStr := func(s []byte) {
			var l [4]byte
			binary.BigEndian.PutUint32(l[:], uint32(len(s)))
			out = append(out, l[:]...)
			out = append(out, s...)
		}
		appendStr(sid)
		out = append(out, 50) // SSH_MSG_USERAUTH_REQUEST
		appendStr([]byte("alice"))
		appendStr([]byte("ssh-connection"))
		appendStr([]byte("publickey"))
		return out
	}

	if _, err := ca1.Sign(signer.PublicKey(), buildUserauth(sidB)); err == nil {
		t.Fatal("expected userauth signing with mismatched session ID to be rejected")
	}
	if _, err := ca1.Sign(signer.PublicKey(), buildUserauth(sidA)); err != nil {
		t.Fatalf("expected userauth signing with matching session ID to succeed: %v", err)
	}

	// Forwarding bind cannot transition to non-forwarding and enforces maxSessionHops=16.
	ca2 := backend.NewConnAgent(PeerInfo{PID: 2})
	if _, err := ca2.Extension(extSessionBind, makeBind(sidA, true)); err != nil {
		t.Fatalf("forwarding bind 1 failed: %v", err)
	}
	if _, err := ca2.Extension(extSessionBind, makeBind(sidB, false)); err == nil {
		t.Fatal("expected error transitioning forwarding bind to non-forwarding")
	}
	for i := 1; i < maxSessionHops; i++ {
		if _, err := ca2.Extension(extSessionBind, makeBind(sidA, true)); err != nil {
			t.Fatalf("forwarding bind %d failed: %v", i+1, err)
		}
	}
	if _, err := ca2.Extension(extSessionBind, makeBind(sidA, true)); err == nil {
		t.Fatal("expected error exceeding maxSessionHops")
	}
}

func TestConnAgentSigners_EnforcesPolicyAndLock(t *testing.T) {
	pemStr, _, fp, err := GenerateSSHKey("ed25519", "SignerKey")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParsePrivateKey([]byte(pemStr), nil)
	if err != nil {
		t.Fatal(err)
	}
	denyPrompter := &stubPrompter{err: os.ErrPermission}
	backend := NewEnpassAgent([]LoadedKey{{
		PublicKeyInfo: PublicKeyInfo{ItemTitle: "SignerKey", Fingerprint: fp, PublicKey: signer.PublicKey()},
		Signer:        signer,
	}}, AgentOptions{ApprovalMode: ApprovalPerRequest, Prompter: denyPrompter})

	ca := backend.NewConnAgent(PeerInfo{PID: 10, AppName: "test", AppStartTime: 1})
	signers, err := ca.Signers()
	if err != nil || len(signers) != 1 {
		t.Fatalf("Signers() = (%d, %v)", len(signers), err)
	}
	if _, err := signers[0].Sign(rand.Reader, []byte("hello")); err == nil {
		t.Fatal("expected Signer from Signers() to enforce PolicyEngine denial")
	}
}

func TestPolicyEngine_RefusesZeroStartTimeCache_And_NegativeDurations(t *testing.T) {
	prompter := &stubPrompter{}
	p := NewPolicyEngine(ApprovalPerApp, 10*time.Minute, prompter)

	// AppStartTime == 0 and StartTime == 0 must never be cached.
	req := ApprovalRequest{
		Key:  PublicKeyInfo{Fingerprint: "SHA256:test"},
		Peer: PeerInfo{PID: 123, AppName: "Code.exe", AppStartTime: 0, StartTime: 0},
	}
	if err := p.Authorize(req); err != nil {
		t.Fatal(err)
	}
	if err := p.Authorize(req); err != nil {
		t.Fatal(err)
	}
	if got := prompter.calls.Load(); got != 2 {
		t.Fatalf("expected 2 prompts when start times are 0 (no caching), got %d", got)
	}

	if _, err := ParseConfig([]byte(`auto_lock = "-5m"`)); err == nil {
		t.Fatal("expected negative auto_lock duration to be rejected")
	}
	if _, err := ParseConfig([]byte(`approval_ttl = "-10s"`)); err == nil {
		t.Fatal("expected negative approval_ttl duration to be rejected")
	}
}

func TestCleanStaleSocket_RefusesNonSocketFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test")
	}
	dir, err := os.MkdirTemp("/tmp", "ep-sec-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	regular := filepath.Join(dir, "not-a-socket")
	if err := os.WriteFile(regular, []byte("important"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cleanStaleSocket(regular); err == nil {
		t.Fatal("expected cleanStaleSocket to refuse deleting regular file")
	}
	if _, err := os.Stat(regular); err != nil {
		t.Fatalf("regular file should still exist, got err=%v", err)
	}
}
