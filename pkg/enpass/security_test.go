package enpass

import (
	"bytes"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func TestSecurity_FilterFieldsAllowlist(t *testing.T) {
	vault := openCopiedTestVault(t)
	vault.FilterFields = []string{"title) = 1 OR 1=1 --"}
	if _, err := vault.GetEntries("password", []string{"Whatever"}); err == nil {
		t.Fatal("expected SQL injection attempt in FilterFields to return an error")
	}
}

func TestSecurity_ReadAttachmentRejectsPathTraversal(t *testing.T) {
	vault := openCopiedTestVault(t)
	_, err := vault.ReadAttachment(Attachment{
		UUID:     "../../etc/passwd",
		Name:     "secret.txt",
		password: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err == nil {
		t.Fatal("expected ReadAttachment to reject non-UUID path traversal")
	}
}

func TestSecurity_TOTPValidationNoPanic(t *testing.T) {
	now := time.Unix(1700000000, 0)

	// Invalid digits (32 previously caused divide-by-zero panic; 100 caused DoS).
	for _, uri := range []string{
		"otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=32",
		"otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=100",
		"otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=abc",
		"otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=0",
		"otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP",
	} {
		if _, err := ComputeTOTP(uri, now); err == nil {
			t.Fatalf("expected error for invalid TOTP URI %q", uri)
		}
	}

	if _, err := ComputeTOTP("JBSWY3DPEHPK3PXP", time.Unix(-5, 0)); err == nil {
		t.Fatal("expected error for negative timestamp")
	}

	code, period, rem, err := ComputeTOTPWithPeriod("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60", now)
	if err != nil {
		t.Fatalf("ComputeTOTPWithPeriod valid custom params: %v", err)
	}
	if len(code) != 8 || period != 60 || rem <= 0 || rem > 60 {
		t.Fatalf("unexpected custom TOTP output: code=%q period=%d rem=%d", code, period, rem)
	}
}

func TestSecurity_MalformedKeyLengthsNoPanic(t *testing.T) {
	tmpDir := copyTestVault(t)
	vault, err := NewVault(tmpDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()

	// Short DBKey must return error, not panic.
	if err := vault.OpenReadOnly(&VaultCredentials{DBKey: []byte{1, 2, 3}}); err == nil {
		t.Fatal("expected error for short DBKey")
	}

	// Oversized or undersized itemKey must return error, not panic.
	cBadLong := Card{UUID: "a2ec30c0-aeed-41f7-aed7-cc50e69ff506", Type: "password", Sensitive: true, value: "abcd", itemKey: make([]byte, 60)}
	if _, err := cBadLong.Decrypt(); err == nil {
		t.Fatal("expected error for 60-byte itemKey")
	}
}

func TestSecurity_UpdateEntryRotatesItemKey(t *testing.T) {
	tmpDir := copyTestVault(t)
	vault, err := NewVault(tmpDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()

	if err := vault.Open(&VaultCredentials{Password: testPassword}); err != nil {
		t.Fatalf("Open: %v", err)
	}

	uuid, err := vault.CreateSSHKeyEntry(&SSHKeyEntryData{
		Title:         "RotateTest",
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nfake-pem-payload\n-----END OPENSSH PRIVATE KEY-----",
		PublicKey:     "ssh-ed25519 AAAA rotate",
		Fingerprint:   "SHA256:rotate",
		Passphrase:    "old-passphrase",
	})
	if err != nil {
		t.Fatalf("CreateSSHKeyEntry: %v", err)
	}

	var beforeKey []byte
	if err := vault.db.QueryRow("SELECT key FROM item WHERE uuid = ?", uuid).Scan(&beforeKey); err != nil {
		t.Fatal(err)
	}

	if err := vault.UpdateEntry(uuid, &EntryData{Password: "new-passphrase"}); err != nil {
		t.Fatalf("UpdateEntry: %v", err)
	}

	var afterKey []byte
	if err := vault.db.QueryRow("SELECT key FROM item WHERE uuid = ?", uuid).Scan(&afterKey); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(beforeKey, afterKey) {
		t.Fatal("expected item.key to rotate when updating password")
	}

	// Both the updated password and the sibling encrypted Private Key field must decrypt cleanly.
	fields, err := vault.GetAllFields("", []string{"RotateTest"})
	if err != nil {
		t.Fatal(err)
	}
	var gotPass, gotPriv string
	for _, f := range fields {
		if f.UUID != uuid {
			continue
		}
		dec, derr := f.Decrypt()
		if derr != nil {
			t.Fatalf("Decrypt field %q (%s) after key rotation: %v", f.Label, f.Type, derr)
		}
		if f.Type == "password" {
			gotPass = dec
		}
		if f.Label == "Private Key" {
			gotPriv = dec
		}
	}
	if gotPass != "new-passphrase" {
		t.Fatalf("password after rotation = %q, want new-passphrase", gotPass)
	}
	if !bytes.Contains([]byte(gotPriv), []byte("fake-pem-payload")) {
		t.Fatalf("sibling private key after rotation = %q", gotPriv)
	}
}

func TestCard_Decrypt_SensitiveNonPasswordPlaintextFallbackAndStrictPassword(t *testing.T) {
	// (a) Plaintext sensitive=1 non-password field returns plaintext instead of hex decode failure.
	cPlain := &Card{
		UUID:      "a2ec30c0-aeed-41f7-aed7-cc50e69ff506",
		Type:      "text",
		Label:     "API Key",
		Sensitive: true,
		value:     "plaintext-api-token",
		itemKey:   make([]byte, 44),
	}
	gotPlain, err := cPlain.Decrypt()
	if err != nil {
		t.Fatalf("expected plaintext sensitive text field to succeed, got err: %v", err)
	}
	if gotPlain != "plaintext-api-token" {
		t.Fatalf("got %q, want %q", gotPlain, "plaintext-api-token")
	}

	// (b) Type == "password" stays strictly fail-closed on non-hex ciphertext.
	cBadPass := &Card{
		UUID:      "a2ec30c0-aeed-41f7-aed7-cc50e69ff506",
		Type:      "password",
		Label:     "Password",
		Sensitive: true,
		value:     "not-hex-ciphertext",
		itemKey:   make([]byte, 44),
	}
	if _, err := cBadPass.Decrypt(); err == nil {
		t.Fatal("expected error for non-hex password field")
	}
}
