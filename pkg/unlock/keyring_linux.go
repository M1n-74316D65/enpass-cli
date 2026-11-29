//go:build linux

package unlock

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/sirupsen/logrus"
)

const linuxKeyringService = "enpass-cli"

// KeyringStore abstracts OS-native secret storage for derived Enpass DB keys.
type KeyringStore interface {
	Read() ([]byte, error)
	Write([]byte) error
	Clean() error
}

type linuxKeyringStore struct {
	logger              logrus.Logger
	account             string
	secretToolPath      string
	wasReadSuccessfully bool
}

// NewKeyringStore returns a Linux freedesktop Secret Service store backed by `secret-tool`.
func NewKeyringStore(account string, logLevel logrus.Level) (KeyringStore, error) {
	if account == "" {
		return nil, errors.New("empty keyring store account")
	}
	path, err := exec.LookPath("secret-tool")
	if err != nil {
		return nil, errors.New("Linux keyring unlock requires 'secret-tool' (libsecret-tools) and a running Secret Service daemon")
	}
	s := &linuxKeyringStore{
		logger:         *logrus.New(),
		account:        account,
		secretToolPath: path,
	}
	s.logger.SetLevel(logLevel)
	return s, nil
}

func (s *linuxKeyringStore) Read() ([]byte, error) {
	cmd := exec.Command(s.secretToolPath, "lookup", "service", linuxKeyringService, "vault", s.account)
	out, err := cmd.Output()
	if err != nil {
		// secret-tool exits 1 when item is not yet stored.
		return nil, nil
	}
	hexStr := strings.TrimSpace(string(out))
	if hexStr == "" {
		return nil, nil
	}
	dbKey, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("invalid keyring data: %w", err)
	}
	s.wasReadSuccessfully = len(dbKey) > 0
	return dbKey, nil
}

func (s *linuxKeyringStore) Write(dbKey []byte) error {
	if s.wasReadSuccessfully {
		return nil
	}
	if len(dbKey) == 0 {
		return errors.New("empty database key")
	}
	cmd := exec.Command(
		s.secretToolPath, "store",
		"--label=enpass-cli vault key ("+s.account+")",
		"service", linuxKeyringService,
		"vault", s.account,
	)
	cmd.Stdin = bytes.NewBufferString(hex.EncodeToString(dbKey))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("secret-tool store failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *linuxKeyringStore) Clean() error {
	s.wasReadSuccessfully = false
	cmd := exec.Command(s.secretToolPath, "clear", "service", linuxKeyringService, "vault", s.account)
	_ = cmd.Run()
	return nil
}
