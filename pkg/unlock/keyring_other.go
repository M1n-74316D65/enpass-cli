//go:build (!darwin || !cgo) && !linux && !windows

package unlock

import (
	"errors"

	"github.com/sirupsen/logrus"
)

// NewKeyringStore returns an unsupported error on platforms without OS keyring integration.
func NewKeyringStore(_ string, _ logrus.Level) (KeyringStore, error) {
	return nil, errors.New("OS keyring unlock is not supported on this platform")
}
