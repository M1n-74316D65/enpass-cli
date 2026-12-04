package unlock

import (
	"bytes"
	"os"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestEncryptDecrypt_RoundTripAndTruncatedData(t *testing.T) {
	pass := []byte("0123456789abcdef0123456789abcdef")
	plain := []byte("super-secret-db-key-bytes")

	ct, err := encrypt(pass, plain, minKdfIterCount)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	got, err := decrypt(pass, ct, minKdfIterCount)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("round-trip mismatch: got %q, want %q", got, plain)
	}

	// Wrong passphrase must fail cleanly.
	if _, err := decrypt([]byte("wrong-passphrase-bytes-012345678"), ct, minKdfIterCount); err == nil {
		t.Fatal("expected decrypt with wrong passphrase to fail")
	}

	// Truncated inputs (0..27 bytes) must return an error and NEVER panic.
	for l := 0; l < bytesIV+bytesSalt+bytesGCMTag; l++ {
		bad := make([]byte, l)
		if _, err := decrypt(pass, bad, minKdfIterCount); err == nil {
			t.Fatalf("expected error for truncated ciphertext len=%d", l)
		}
	}
}

func TestSecureStore_ReadWriteCleanAndCollisionResistance(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	s1, err := NewSecureStore("/work/Primary", logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("NewSecureStore 1: %v", err)
	}
	s2, err := NewSecureStore("/personal/Primary", logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("NewSecureStore 2: %v", err)
	}
	if s1.path == s2.path {
		t.Fatalf("expected different vault paths with same basename to have distinct store files: %q", s1.path)
	}

	if err := s1.GeneratePassphrase("12345678", "pepper", 10000); err != nil {
		t.Fatalf("GeneratePassphrase: %v", err)
	}
	if err := s2.GeneratePassphrase("12345678", "pepper", 10000); err != nil {
		t.Fatalf("GeneratePassphrase 2: %v", err)
	}

	// Missing file returns (nil, nil).
	if got, err := s1.Read(); err != nil || got != nil {
		t.Fatalf("expected (nil, nil) on missing store, got (%v, %v)", got, err)
	}

	key1 := []byte("db-key-one-0123456789abcdef01234")
	key2 := []byte("db-key-two-fedcba9876543210fedcb")
	if err := s1.Write(key1); err != nil {
		t.Fatalf("Write 1: %v", err)
	}
	if err := s2.Write(key2); err != nil {
		t.Fatalf("Write 2: %v", err)
	}

	info, err := os.Stat(s1.path)
	if err != nil {
		t.Fatalf("Stat store: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store file mode = %04o, want 0600", info.Mode().Perm())
	}

	got1, err := s1.Read()
	if err != nil || !bytes.Equal(got1, key1) {
		t.Fatalf("Read 1 mismatch: got=%x err=%v", got1, err)
	}
	got2, err := s2.Read()
	if err != nil || !bytes.Equal(got2, key2) {
		t.Fatalf("Read 2 mismatch: got=%x err=%v", got2, err)
	}

	if err := s1.Clean(); err != nil {
		t.Fatalf("Clean 1: %v", err)
	}
	if _, err := os.Stat(s1.path); !os.IsNotExist(err) {
		t.Fatalf("expected store file to be removed after Clean, err=%v", err)
	}
}
