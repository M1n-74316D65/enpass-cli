package unlock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

const (
	fileNamePref = "enpasscli-"
	fileMode     = 0o600
)

type SecureStore struct {
	logger              logrus.Logger
	path                string
	passphrase          []byte
	kdfIterCount        int
	wasReadSuccessfully bool
}

func NewSecureStore(name string, logLevel logrus.Level) (*SecureStore, error) {
	store := SecureStore{logger: *logrus.New()}
	store.logger.SetLevel(logLevel)
	store.logger.Debug("resolving store file path")
	var err error
	store.path, err = store.resolveStorePath(name)
	if err != nil {
		return &store, errors.Wrap(err, "could not load store file")
	}
	return &store, nil
}

func storeFileNameFor(name string) string {
	sum := sha256.Sum256([]byte(name))
	return fileNamePref + hex.EncodeToString(sum[:16])
}

func ensurePrivateStoreDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("store directory %q is not a regular directory", dir)
	}
	if err := verifyPrivateDirOwner(info, dir); err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func (store *SecureStore) resolveStorePath(name string) (string, error) {
	if name == "" {
		return "", errors.New("empty store name")
	}
	var candidates []string
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "enpass-cli"))
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		candidates = append(candidates, filepath.Join(cacheDir, "enpass-cli"))
	}
	candidates = append(candidates, filepath.Join(os.TempDir(), secureStoreUIDSubdir()))

	var lastErr error
	fileName := storeFileNameFor(name)
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		store.logger.WithField("storeDir", dir).Debug("trying store directory")
		if err := ensurePrivateStoreDir(dir); err != nil {
			lastErr = err
			store.logger.WithError(err).Debug("skipping store directory")
			continue
		}
		return filepath.Join(dir, fileName), nil
	}
	if lastErr == nil {
		lastErr = errors.New("no suitable private store directory found")
	}
	return "", lastErr
}

func (store *SecureStore) GeneratePassphrase(pin string, pepper string, kdfIterCount int) error {
	store.logger.WithField("kdfIterCount", kdfIterCount).Debug("generating store passphrase from pin")
	store.kdfIterCount = kdfIterCount
	data := make([]byte, 0, len(pin)+len(pepper))
	data = append(data, pin...)
	data = append(data, pepper...)
	defer clear(data)
	clear(store.passphrase)
	store.passphrase = sha256sum(data)
	return nil
}

func (store *SecureStore) Read() ([]byte, error) {
	if store.passphrase == nil {
		return nil, errors.New("empty store passphrase")
	}
	if store.path == "" {
		return nil, errors.New("uninitialized store path")
	}
	info, err := os.Lstat(store.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // nothing to read
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("store file %q is not a regular file", store.path)
	}
	if err := verifyPrivateFileOwner(info, store.path); err != nil {
		return nil, err
	}

	store.logger.Debug("reading store data")
	data, err := os.ReadFile(store.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil // nothing to read
	}
	store.logger.Debug("decrypting store data")
	ts := time.Now().UnixNano()
	dbKey, err := decrypt(store.passphrase, data, store.kdfIterCount)
	ts = time.Now().UnixNano() - ts
	store.logger.Trace("decrypted in ", ts/int64(time.Millisecond), "ms")
	if err != nil {
		return nil, err
	}
	store.wasReadSuccessfully = (len(dbKey) > 0)
	return dbKey, nil
}

func (store *SecureStore) Write(dbKey []byte) error {
	if store.wasReadSuccessfully {
		return nil // no need to overwrite the file if read was already successful
	}
	if store.passphrase == nil {
		return errors.New("empty store passphrase")
	}
	if store.path == "" {
		return errors.New("uninitialized store path")
	}
	if err := ensurePrivateStoreDir(filepath.Dir(store.path)); err != nil {
		return err
	}

	store.logger.Debug("encrypting store data")
	data, err := encrypt(store.passphrase, dbKey, store.kdfIterCount)
	if err != nil {
		return err
	}
	store.logger.Debug("writing store data")

	tmp, err := os.CreateTemp(filepath.Dir(store.path), ".enpass-store-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(fileMode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, store.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (store *SecureStore) Clean() error {
	store.wasReadSuccessfully = false
	clear(store.passphrase)
	store.passphrase = nil
	if store.path == "" {
		return nil
	}
	if err := os.Remove(store.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
