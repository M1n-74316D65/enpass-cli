package enpass

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
)

func copyTestVaultForSSH(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"vault.enpassdb", "vault.json"} {
		data, err := os.ReadFile(filepath.Join(vaultPath, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func TestVault_OpenReadOnly(t *testing.T) {
	dir := copyTestVaultForSSH(t)

	v, err := NewVault(dir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	defer v.Close()

	if err := v.OpenReadOnly(&VaultCredentials{Password: testPassword}); err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}

	entries, err := v.GetEntries("password", nil)
	if err != nil {
		t.Fatalf("GetEntries: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}

	// Writing to a read-only vault must fail.
	if _, err := v.CreateEntry(&EntryData{Title: "Should Fail", Password: "x"}); err == nil {
		t.Fatal("expected write to read-only vault to fail, but it succeeded")
	}
}

func TestVault_CreateSSHKeyEntry_And_SensitiveTextDecrypt(t *testing.T) {
	dir := copyTestVaultForSSH(t)

	v, err := NewVault(dir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	defer v.Close()

	if err := v.Open(&VaultCredentials{Password: testPassword}); err != nil {
		t.Fatalf("Open: %v", err)
	}

	const fakePEM = "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEYDATA\n-----END OPENSSH PRIVATE KEY-----\n"
	const fakePub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST GitHub"
	const fakeFP = "SHA256:testfingerprint"

	id, err := v.CreateSSHKeyEntry(&SSHKeyEntryData{
		Title:         "GitHub Work",
		PrivateKeyPEM: fakePEM,
		PublicKey:     fakePub,
		Fingerprint:   fakeFP,
		Passphrase:    "key-pass-123",
		Tag:           "ssh",
		Notes:         "Work SSH key",
	})
	if err != nil {
		t.Fatalf("CreateSSHKeyEntry: %v", err)
	}
	if id == "" {
		t.Fatal("expected non-empty UUID")
	}

	// Verify tag linking.
	tags, err := v.GetItemTags()
	if err != nil {
		t.Fatalf("GetItemTags: %v", err)
	}
	if len(tags[id]) != 1 || tags[id][0] != "ssh" {
		t.Fatalf("expected tag [ssh], got %v", tags[id])
	}

	// Verify sensitive custom text field decrypts properly.
	fields, err := v.GetAllFields("", []string{"GitHub Work"})
	if err != nil {
		t.Fatalf("GetAllFields: %v", err)
	}

	var gotPriv, gotPub, gotPass string
	for _, f := range fields {
		if f.UUID != id {
			continue
		}
		if f.IsArchived() {
			t.Fatal("new entry should not be archived")
		}
		val, err := f.Decrypt()
		if err != nil {
			t.Fatalf("Decrypt(%s/%s): %v", f.Label, f.Type, err)
		}
		switch {
		case f.Label == "Private Key":
			if !f.Sensitive {
				t.Error("Private Key field must be marked sensitive")
			}
			gotPriv = val
		case f.Label == "Public Key":
			gotPub = val
		case f.Type == "password":
			gotPass = val
		}
	}

	if gotPriv != fakePEM {
		t.Errorf("Private Key mismatch: got %q, want %q", gotPriv, fakePEM)
	}
	if gotPub != fakePub {
		t.Errorf("Public Key mismatch: got %q, want %q", gotPub, fakePub)
	}
	if gotPass != "key-pass-123" {
		t.Errorf("Passphrase mismatch: got %q, want %q", gotPass, "key-pass-123")
	}

	// Verify ModTime works.
	if mt, err := v.ModTime(); err != nil || mt.IsZero() {
		t.Fatalf("ModTime failed: %v, %v", mt, err)
	}
}
