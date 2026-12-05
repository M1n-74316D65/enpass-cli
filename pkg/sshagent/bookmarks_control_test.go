package sshagent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/sirupsen/logrus"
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

func TestSyncSSHConfig_URLBookmarks_NoHostNameAndWildcardSafe(t *testing.T) {
	u, h, p, ok := ParseSSHURL("ssh://alice@*.example.com:2222")
	if !ok || u != "alice" || h != "*.example.com" || p != 2222 {
		t.Fatalf("ParseSSHURL wildcard: got (%q, %q, %d, %v)", u, h, p, ok)
	}

	vaultDir := copyTestVault(t)
	v, err := enpass.NewVault(vaultDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	if err := v.Open(&enpass.VaultCredentials{Password: testVaultPassword}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer v.Close()

	pemGH, pubGH, fpGH, err := GenerateSSHKey("ed25519", "GitHub")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.CreateSSHKeyEntry(&enpass.SSHKeyEntryData{
		Title:         "GitHub",
		PrivateKeyPEM: pemGH,
		PublicKey:     pubGH,
		Fingerprint:   fpGH,
		URL:           "ssh://git@github.com",
		Tag:           "ssh",
	}); err != nil {
		t.Fatalf("CreateSSHKeyEntry GitHub: %v", err)
	}

	pemWild, pubWild, fpWild, err := GenerateSSHKey("ed25519", "WildcardHost")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.CreateSSHKeyEntry(&enpass.SSHKeyEntryData{
		Title:         "WildcardHost",
		PrivateKeyPEM: pemWild,
		PublicKey:     pubWild,
		Fingerprint:   fpWild,
		URL:           "ssh://alice@*.example.com",
		Tag:           "ssh",
	}); err != nil {
		t.Fatalf("CreateSSHKeyEntry WildcardHost: %v", err)
	}

	keys, err := LoadKeysFromVault(v, LoadOptions{VaultName: "TestVault", Tags: []string{"ssh"}})
	if err != nil {
		t.Fatalf("LoadKeysFromVault: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 loaded keys, got %d", len(keys))
	}

	sshDir := t.TempDir()
	managedPath, count, err := SyncSSHConfig(keys, nil, "/tmp/enpass-agent.sock", sshDir)
	if err != nil {
		t.Fatalf("SyncSSHConfig: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 keys, got %d", count)
	}

	managedBytes, err := os.ReadFile(managedPath)
	if err != nil {
		t.Fatal(err)
	}
	managedStr := string(managedBytes)
	for _, want := range []string{
		"Host github.com",
		"    User git",
		"Host *.example.com",
		"    User alice",
		"    IdentityFile ",
		"    IdentitiesOnly yes",
	} {
		if !strings.Contains(managedStr, want) {
			t.Errorf("managed config missing %q:\n%s", want, managedStr)
		}
	}
	if strings.Contains(managedStr, "HostName ") {
		t.Fatalf("expected URL-derived bookmarks not to emit HostName, got:\n%s", managedStr)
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

type noopPrompter struct{}

func (noopPrompter) Approve(ApprovalRequest) error { return nil }

func TestControlSocket_EnrichedStatus_Approvals_Revoke_And_LockedBookmarks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix control socket test")
	}

	pemStr, _, fp, err := GenerateSSHKey("ed25519", "DeployKey")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParsePrivateKey([]byte(pemStr), nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := []LoadedKey{{
		PublicKeyInfo: PublicKeyInfo{
			VaultName:   "TestVault",
			ItemUUID:    "item-1",
			ItemTitle:   "DeployKey",
			KeyType:     signer.PublicKey().Type(),
			Fingerprint: fp,
			Comment:     "TestVault/DeployKey",
			PublicKey:   signer.PublicKey(),
			Bookmarks: []SSHBookmark{{
				Aliases: []string{"prod-host"},
				User:    "deploy",
				Port:    2222,
			}},
		},
		Signer: signer,
	}}

	backend := NewEnpassAgent(keys, AgentOptions{
		ApprovalMode:    ApprovalPerApp,
		ApprovalTTL:     5 * time.Minute,
		AutoLock:        10 * time.Minute,
		CachePublicKeys: true,
		Prompter:        noopPrompter{},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sockDir, err := os.MkdirTemp("/tmp", "ep-ctl2-*")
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

	// Trigger signing as a verified app so PolicyEngine caches an approval.
	ca := backend.NewConnAgent(PeerInfo{
		PID:          777,
		AppName:      "Ghostty",
		AppPath:      "/Applications/Ghostty.app",
		AppStartTime: 123456,
		Verified:     true,
	})
	if _, err := ca.Sign(signer.PublicKey(), []byte("payload")); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	ctlPath := ControlSocketPath(sockPath)
	st, err := SendControlCommand(ctlPath, "status")
	if err != nil || !st.OK {
		t.Fatalf("status failed: %+v, err=%v", st, err)
	}
	if len(st.Keys) != 1 || st.Keys[0].PublicKey == "" || len(st.Keys[0].Bookmarks) != 1 {
		t.Fatalf("expected enriched PublicKey + Bookmarks in status: %+v", st.Keys)
	}
	if st.AutoLockIn <= 0 || st.EventSeq == 0 {
		t.Fatalf("expected positive AutoLockIn and EventSeq, got autoLockIn=%d seq=%d", st.AutoLockIn, st.EventSeq)
	}
	if len(st.Approvals) != 1 || st.Approvals[0].DisplayScope != "Ghostty.app" || st.Approvals[0].KeyTitle != "DeployKey" {
		t.Fatalf("unexpected Approvals snapshot: %+v", st.Approvals)
	}

	// Revoke missing scope returns error.
	badRevoke, err := SendControlRequest(ctlPath, ControlRequest{
		Action:      "revoke-approval",
		Fingerprint: fp,
		Scope:       "nonexistent",
	})
	if err != nil || badRevoke.OK {
		t.Fatalf("expected OK=false for missing approval, got %+v err=%v", badRevoke, err)
	}

	// Revoke active approval.
	revResp, err := SendControlRequest(ctlPath, ControlRequest{
		Action:      "revoke-approval",
		Fingerprint: st.Approvals[0].Fingerprint,
		Scope:       st.Approvals[0].Scope,
	})
	if err != nil || !revResp.OK || len(revResp.Approvals) != 0 {
		t.Fatalf("expected approval revoked, got %+v err=%v", revResp, err)
	}

	// Re-approve, then clear-approvals.
	if _, err := ca.Sign(signer.PublicKey(), []byte("payload2")); err != nil {
		t.Fatalf("Sign 2: %v", err)
	}
	clrResp, err := SendControlCommand(ctlPath, "clear-approvals")
	if err != nil || !clrResp.OK || len(clrResp.Approvals) != 0 {
		t.Fatalf("expected clear-approvals empty, got %+v err=%v", clrResp, err)
	}

	// Lock agent -> bookmarks remain preserved in pubCache when CachePublicKeys is true.
	lockedResp, err := SendControlCommand(ctlPath, "lock")
	if err != nil || !lockedResp.OK || !lockedResp.Locked {
		t.Fatalf("expected locked status, got %+v err=%v", lockedResp, err)
	}
	if len(lockedResp.Keys) != 1 || len(lockedResp.Keys[0].Bookmarks) != 1 {
		t.Fatalf("expected locked pubCache to preserve bookmarks, got %+v", lockedResp.Keys)
	}
}
