//go:build linux

package unlock

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	linuxKeyringService = "enpass-cli"
	linuxKeyringTimeout = 30 * time.Second
)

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
	ctx, cancel := context.WithTimeout(context.Background(), linuxKeyringTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.secretToolPath, "lookup", "--", "service", linuxKeyringService, "vault", s.account)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	defer clear(out)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && strings.TrimSpace(stderr.String()) == "" {
			// secret-tool exits 1 with empty stderr when item is not yet stored.
			return nil, nil
		}
		return nil, fmt.Errorf("secret-tool lookup failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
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
	ctx, cancel := context.WithTimeout(context.Background(), linuxKeyringTimeout)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		s.secretToolPath, "store",
		"--label=enpass-cli vault key ("+s.account+")",
		"--",
		"service", linuxKeyringService,
		"vault", s.account,
	)
	hexBuf := []byte(hex.EncodeToString(dbKey))
	defer clear(hexBuf)
	cmd.Stdin = bytes.NewReader(hexBuf)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("secret-tool store failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *linuxKeyringStore) Clean() error {
	s.wasReadSuccessfully = false
	ctx, cancel := context.WithTimeout(context.Background(), linuxKeyringTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.secretToolPath, "clear", "--", "service", linuxKeyringService, "vault", s.account)
	if out, err := cmd.CombinedOutput(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && strings.TrimSpace(string(out)) == "" {
			return nil
		}
		return fmt.Errorf("secret-tool clear failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
