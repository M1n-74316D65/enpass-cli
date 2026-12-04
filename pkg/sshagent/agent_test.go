package sshagent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const testVaultPassword = "absolutely-No-clue"

func copyTestVault(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"vault.enpassdb", "vault.json"} {
		data, err := os.ReadFile(filepath.Join("../../test", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func TestVaultLoadAndServeAgent_EndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test skipped on windows")
	}

	vaultDir := copyTestVault(t)
	v, err := enpass.NewVault(vaultDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	if err := v.Open(&enpass.VaultCredentials{Password: testVaultPassword}); err != nil {
		t.Fatalf("Open: %v", err)
	}

	// 1. Ed25519 key stored via CreateSSHKeyEntry
	edPEM, edPub, edFP, err := GenerateSSHKey("ed25519", "Ed25519 Key")
	if err != nil {
		t.Fatalf("GenerateSSHKey ed25519: %v", err)
	}
	if _, err := v.CreateSSHKeyEntry(&enpass.SSHKeyEntryData{
		Title:         "Ed25519 Key",
		PrivateKeyPEM: edPEM,
		PublicKey:     edPub,
		Fingerprint:   edFP,
		Tag:           "ssh",
	}); err != nil {
		t.Fatalf("CreateSSHKeyEntry ed25519: %v", err)
	}

	// 2. ECDSA P-256 key
	ecPEM, ecPub, ecFP, err := GenerateSSHKey("ecdsa", "ECDSA Key")
	if err != nil {
		t.Fatalf("GenerateSSHKey ecdsa: %v", err)
	}
	if _, err := v.CreateSSHKeyEntry(&enpass.SSHKeyEntryData{
		Title:         "ECDSA Key",
		PrivateKeyPEM: ecPEM,
		PublicKey:     ecPub,
		Fingerprint:   ecFP,
		Tag:           "ssh",
	}); err != nil {
		t.Fatalf("CreateSSHKeyEntry ecdsa: %v", err)
	}

	// 3. Passphrase-protected RSA-2048 key stored in Notes + password field
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaPass := "super-secret-passphrase"
	rsaBlock, err := ssh.MarshalPrivateKeyWithPassphrase(rsaKey, "RSA Key", []byte(rsaPass))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	rsaPEM := string(pem.EncodeToMemory(rsaBlock))
	if _, err := v.CreateEntry(&enpass.EntryData{
		Title:    "RSA Key",
		Password: rsaPass,
		Notes:    "Key in notes:\n" + rsaPEM,
	}); err != nil {
		t.Fatalf("CreateEntry rsa: %v", err)
	}

	// 4. Trashed key (must be excluded)
	trPEM, trPub, trFP, err := GenerateSSHKey("ed25519", "Trashed Key")
	if err != nil {
		t.Fatalf("GenerateSSHKey trashed: %v", err)
	}
	trID, err := v.CreateSSHKeyEntry(&enpass.SSHKeyEntryData{
		Title:         "Trashed Key",
		PrivateKeyPEM: trPEM,
		PublicKey:     trPub,
		Fingerprint:   trFP,
		Tag:           "ssh",
	})
	if err != nil {
		t.Fatalf("CreateSSHKeyEntry trashed: %v", err)
	}
	if err := v.TrashEntry(trID); err != nil {
		t.Fatalf("TrashEntry: %v", err)
	}
	v.Close()

	// Re-open read-only and load keys.
	roVault, err := enpass.NewVault(vaultDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("NewVault RO: %v", err)
	}
	if err := roVault.OpenReadOnly(&enpass.VaultCredentials{Password: testVaultPassword}); err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer roVault.Close()

	keys, err := LoadKeysFromVault(roVault, LoadOptions{VaultName: "TestVault"})
	if err != nil {
		t.Fatalf("LoadKeysFromVault: %v", err)
	}
	if len(keys) != 3 {
		t.Fatalf("expected 3 keys (excluding trashed), got %d", len(keys))
	}

	// Verify tag filter returns only the 2 tagged keys.
	taggedKeys, err := LoadKeysFromVault(roVault, LoadOptions{VaultName: "TestVault", Tags: []string{"ssh"}})
	if err != nil {
		t.Fatalf("LoadKeysFromVault tagged: %v", err)
	}
	if len(taggedKeys) != 2 {
		t.Fatalf("expected 2 tagged keys, got %d", len(taggedKeys))
	}

	// Start agent over a real Unix socket (keep path under macOS 104-byte sun_path limit).
	sockDir, err := os.MkdirTemp("/tmp", "ep-agent-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "agent.sock")

	backend := NewEnpassAgent(keys, AgentOptions{
		ApprovalMode:    ApprovalNever,
		CachePublicKeys: true,
		UnlockFunc: func() ([]LoadedKey, error) {
			return LoadKeysFromVault(roVault, LoadOptions{VaultName: "TestVault"})
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ListenAndServe(ctx, backend, sockPath, logrus.New())
	}()

	// Wait for socket to appear.
	var conn net.Conn
	for i := 0; i < 40; i++ {
		conn, err = net.Dial("unix", sockPath)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("could not connect to agent socket: %v", err)
	}
	defer conn.Close()

	client := agent.NewClient(conn)

	// 1. List keys
	listed, err := client.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(listed) != 3 {
		t.Fatalf("expected 3 listed keys, got %d", len(listed))
	}

	// 2. Sign with all 3 keys, including RSA-SHA2-256 and RSA-SHA2-512 flags.
	payload := []byte("hello-enpass-ssh-agent")
	for _, k := range listed {
		pubKey, err := ssh.ParsePublicKey(k.Marshal())
		if err != nil {
			t.Fatalf("ParsePublicKey: %v", err)
		}
		if pubKey.Type() == ssh.KeyAlgoRSA {
			for _, tc := range []struct {
				flag agent.SignatureFlags
				want string
			}{
				{agent.SignatureFlagRsaSha256, ssh.KeyAlgoRSASHA256},
				{agent.SignatureFlagRsaSha512, ssh.KeyAlgoRSASHA512},
			} {
				sig, err := client.SignWithFlags(k, payload, tc.flag)
				if err != nil {
					t.Fatalf("SignWithFlags(%s): %v", tc.want, err)
				}
				if sig.Format != tc.want {
					t.Errorf("RSA sig format = %q, want %q", sig.Format, tc.want)
				}
				if err := pubKey.Verify(payload, sig); err != nil {
					t.Errorf("Verify(%s) failed: %v", tc.want, err)
				}
			}
		} else {
			sig, err := client.Sign(k, payload)
			if err != nil {
				t.Fatalf("Sign(%s): %v", pubKey.Type(), err)
			}
			if err := pubKey.Verify(payload, sig); err != nil {
				t.Errorf("Verify(%s) failed: %v", pubKey.Type(), err)
			}
		}
	}

	// 3. Read-only agent must reject Add / Remove / RemoveAll.
	if err := client.RemoveAll(); err == nil {
		t.Error("expected RemoveAll to fail on read-only agent")
	}

	// 4. Lock clears private keys, keeps public keys cached, and UnlockFunc restores signing.
	if err := client.Lock(nil); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if !backend.IsLocked() {
		t.Fatal("expected backend to be locked")
	}
	listedWhileLocked, err := client.List()
	if err != nil {
		t.Fatalf("List while locked: %v", err)
	}
	if len(listedWhileLocked) != 3 {
		t.Fatalf("expected 3 cached public keys while locked, got %d", len(listedWhileLocked))
	}
	// On-demand unlock via UnlockFunc should allow Sign to succeed.
	if _, err := client.Sign(listedWhileLocked[0], payload); err != nil {
		t.Fatalf("Sign with on-demand unlock failed: %v", err)
	}
	if backend.IsLocked() {
		t.Fatal("expected backend to be unlocked after on-demand Sign")
	}

	// 5. Optional live OpenSSH CLI integration check (ssh-add -l & ssh-keygen -Y sign/verify).
	if sshAdd, err := exec.LookPath("ssh-add"); err == nil {
		cmd := exec.Command(sshAdd, "-l")
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sockPath)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-add -l failed: %v\n%s", err, string(out))
		}
		if !strings.Contains(string(out), edFP) {
			t.Errorf("ssh-add -l output missing Ed25519 fingerprint %s:\n%s", edFP, string(out))
		}
	}

	if sshKeygen, err := exec.LookPath("ssh-keygen"); err == nil {
		tmp := t.TempDir()
		pubFile := filepath.Join(tmp, "ed.pub")
		dataFile := filepath.Join(tmp, "msg.txt")
		allowedFile := filepath.Join(tmp, "allowed_signers")
		_ = os.WriteFile(pubFile, []byte(edPub+"\n"), 0o600)
		_ = os.WriteFile(dataFile, []byte("git commit payload\n"), 0o600)
		_ = os.WriteFile(allowedFile, []byte("dev@example.com "+edPub+"\n"), 0o600)

		signCmd := exec.Command(sshKeygen, "-Y", "sign", "-f", pubFile, "-n", "git", dataFile)
		signCmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sockPath)
		if out, err := signCmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen -Y sign failed: %v\n%s", err, string(out))
		}

		sigBytes, err := os.ReadFile(dataFile + ".sig")
		if err != nil {
			t.Fatalf("read .sig: %v", err)
		}
		verifyCmd := exec.Command(sshKeygen, "-Y", "verify", "-f", allowedFile, "-I", "dev@example.com", "-n", "git", "-s", dataFile+".sig")
		verifyCmd.Stdin = strings.NewReader("git commit payload\n")
		if out, err := verifyCmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen -Y verify failed: %v\n%s\nsig:\n%s", err, string(out), string(sigBytes))
		}
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("ListenAndServe returned error: %v", err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Errorf("expected socket %q to be removed on shutdown", sockPath)
	}
}

func TestAutoLock(t *testing.T) {
	pemStr, _, _, err := GenerateSSHKey("ed25519", "AutoLock")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParsePrivateKey([]byte(pemStr), nil)
	if err != nil {
		t.Fatal(err)
	}

	lockedCalled := make(chan struct{}, 1)
	backend := NewEnpassAgent([]LoadedKey{{
		PublicKeyInfo: PublicKeyInfo{
			ItemTitle:   "AutoLock",
			Fingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
			PublicKey:   signer.PublicKey(),
		},
		Signer: signer,
	}}, AgentOptions{
		ApprovalMode: ApprovalNever,
		AutoLock:     120 * time.Millisecond,
	})
	backend.SetOnLock(func() {
		select {
		case lockedCalled <- struct{}{}:
		default:
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	backend.StartAutoLock(ctx)

	select {
	case <-lockedCalled:
		if !backend.IsLocked() {
			t.Fatal("expected backend to be locked after idle timeout")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for auto-lock")
	}
}
