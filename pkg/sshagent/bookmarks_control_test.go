package sshagent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSyncSSHConfig_Bookmarks_And_IdempotentInclude(t *testing.T) {
	pemStr, _, fp, err := GenerateSSHKey("ed25519", "GitHub Work")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParsePrivateKey([]byte(pemStr), nil)
	if err != nil {
		t.Fatal(err)
	}

	keys := []LoadedKey{{
		PublicKeyInfo: PublicKeyInfo{
			VaultName:   "Work",
			ItemTitle:   "GitHub Work",
			Fingerprint: fp,
			Comment:     "Work/GitHub Work",
			PublicKey:   signer.PublicKey(),
		},
		Signer: signer,
	}}
	rules := []KeyRuleConfig{{
		Item:     "GitHub Work",
		Vault:    "Work",
		Hosts:    []string{"github-work"},
		HostName: "github.com",
		User:     "git",
		Port:     22,
	}}

	sshDir := t.TempDir()
	mainCfg := filepath.Join(sshDir, "config")
	_ = os.WriteFile(mainCfg, []byte("Host existing\n    HostName 10.0.0.1\n"), 0o600)

	managedPath, count, err := SyncSSHConfig(keys, rules, "/tmp/enpass-agent.sock", sshDir)
	if err != nil {
		t.Fatalf("SyncSSHConfig: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 key, got %d", count)
	}

	managedBytes, err := os.ReadFile(managedPath)
	if err != nil {
		t.Fatal(err)
	}
	managedStr := string(managedBytes)
	for _, want := range []string{"Host github-work", "HostName github.com", "User git", "IdentitiesOnly yes"} {
		if !strings.Contains(managedStr, want) {
			t.Errorf("managed config missing %q:\n%s", want, managedStr)
		}
	}

	// Second call must be idempotent (no duplicate Include lines).
	if _, _, err := SyncSSHConfig(keys, rules, "/tmp/enpass-agent.sock", sshDir); err != nil {
		t.Fatalf("SyncSSHConfig second run: %v", err)
	}
	mainBytes, err := os.ReadFile(mainCfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(mainBytes), "Include ") != 1 {
		t.Fatalf("expected exactly 1 Include line, got:\n%s", string(mainBytes))
	}
}

func TestControlSocket_Status_Lock_Reload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix control socket test")
	}

	pemStr, _, fp, err := GenerateSSHKey("ed25519", "CtrlKey")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParsePrivateKey([]byte(pemStr), nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := []LoadedKey{{
		PublicKeyInfo: PublicKeyInfo{
			ItemTitle:   "CtrlKey",
			KeyType:     signer.PublicKey().Type(),
			Fingerprint: fp,
			PublicKey:   signer.PublicKey(),
		},
		Signer: signer,
	}}

	backend := NewEnpassAgent(keys, AgentOptions{
		ApprovalMode:    ApprovalNever,
		CachePublicKeys: true,
		UnlockFunc:      func() ([]LoadedKey, error) { return keys, nil },
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sockDir, err := os.MkdirTemp("/tmp", "ep-ctl-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "agent.sock")
	stopCtl, err := startControlListener(ctx, backend, sockPath)
	if err != nil {
		t.Fatalf("startControlListener: %v", err)
	}
	defer stopCtl()

	// Trigger one sign so audit log has an entry.
	ca := backend.NewConnAgent(PeerInfo{PID: 42, AppName: "test-term"})
	if _, err := ca.Sign(signer.PublicKey(), []byte("payload")); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	ctlPath := ControlSocketPath(sockPath)
	st, err := SendControlCommand(ctlPath, "status")
	if err != nil || !st.OK || st.Locked || st.KeyCount != 1 || len(st.RecentEvents) != 1 {
		t.Fatalf("unexpected status: %+v, err=%v", st, err)
	}

	lockedResp, err := SendControlCommand(ctlPath, "lock")
	if err != nil || !lockedResp.OK || !lockedResp.Locked {
		t.Fatalf("expected locked after lock command: %+v, err=%v", lockedResp, err)
	}

	reloadedResp, err := SendControlCommand(ctlPath, "reload")
	if err != nil || !reloadedResp.OK || reloadedResp.Locked || reloadedResp.KeyCount != 1 {
		t.Fatalf("expected unlocked after reload command: %+v, err=%v", reloadedResp, err)
	}

	_ = ssh.FingerprintSHA256(signer.PublicKey())
	_ = time.Second
}
