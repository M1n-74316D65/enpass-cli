//go:build darwin && cgo

package unlock

import (
	"fmt"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func TestBiometricStore_ReadMissingSkipsPrompt(t *testing.T) {
	account := fmt.Sprintf("enpasscli-nonexistent-%d", time.Now().UnixNano())
	store, err := NewBiometricStore(account, logrus.WarnLevel)
	if err != nil {
		t.Fatalf("NewBiometricStore: %v", err)
	}

	got, err := store.Read()
	if err != nil {
		t.Fatalf("expected nil error for missing biometric entry, got: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil bytes for missing biometric entry, got: %v", got)
	}
}
