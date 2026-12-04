//go:build darwin && cgo

package unlock

import "github.com/sirupsen/logrus"

// NewKeyringStore returns the macOS Touch ID + Keychain store.
func NewKeyringStore(account string, logLevel logrus.Level) (KeyringStore, error) {
	return NewBiometricStore(account, logLevel)
}
