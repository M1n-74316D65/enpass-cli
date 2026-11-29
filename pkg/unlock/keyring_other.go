//go:build (!darwin || !cgo) && !linux && !windows

package unlock

import (
	"errors"

	"github.com/sirupsen/logrus"
)

// KeyringStore abstracts OS-native secret storage for derived Enpass DB keys.
type KeyringStore interface {
	Read() ([]byte, error)
	Write([]byte) error
	Clean() error
}

// NewKeyringStore returns an unsupported error on platforms without OS keyring integration.
func NewKeyringStore(_ string, _ logrus.Level) (KeyringStore, error) {
	return nil, errors.New("OS keyring unlock is not supported on this platform")
}
