//go:build darwin && cgo

package unlock

import "github.com/sirupsen/logrus"

// KeyringStore abstracts OS-native secret storage for derived Enpass DB keys.
type KeyringStore interface {
	Read() ([]byte, error)
	Write([]byte) error
	Clean() error
}

// NewKeyringStore returns the macOS Touch ID + Keychain store.
func NewKeyringStore(account string, logLevel logrus.Level) (KeyringStore, error) {
	return NewBiometricStore(account, logLevel)
}
