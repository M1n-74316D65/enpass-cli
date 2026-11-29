//go:build windows

package unlock

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
)

var (
	modAdvapi32    = windows.NewLazySystemDLL("advapi32.dll")
	procCredReadW  = modAdvapi32.NewProc("CredReadW")
	procCredWriteW = modAdvapi32.NewProc("CredWriteW")
	procCredDelete = modAdvapi32.NewProc("CredDeleteW")
	procCredFree   = modAdvapi32.NewProc("CredFree")
)

type winCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// KeyringStore abstracts OS-native secret storage for derived Enpass DB keys.
type KeyringStore interface {
	Read() ([]byte, error)
	Write([]byte) error
	Clean() error
}

type windowsKeyringStore struct {
	logger              logrus.Logger
	targetName          string
	wasReadSuccessfully bool
}

// NewKeyringStore returns a pure-Go Windows Credential Manager store.
func NewKeyringStore(account string, logLevel logrus.Level) (KeyringStore, error) {
	if account == "" {
		return nil, errors.New("empty keyring store account")
	}
	s := &windowsKeyringStore{
		logger:     *logrus.New(),
		targetName: "enpass-cli:" + account,
	}
	s.logger.SetLevel(logLevel)
	return s, nil
}

func (s *windowsKeyringStore) Read() ([]byte, error) {
	target, err := windows.UTF16PtrFromString(s.targetName)
	if err != nil {
		return nil, err
	}
	var cred *winCredential
	r1, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)),
		credTypeGeneric,
		0,
		uintptr(unsafe.Pointer(&cred)),
	)
	if r1 == 0 {
		if errors.Is(callErr, windows.ERROR_NOT_FOUND) {
			return nil, nil
		}
		return nil, fmt.Errorf("Windows Credential Manager read failed: %w", callErr)
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))

	if cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil {
		return nil, nil
	}
	out := make([]byte, cred.CredentialBlobSize)
	copy(out, unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize))
	s.wasReadSuccessfully = len(out) > 0
	return out, nil
}

func (s *windowsKeyringStore) Write(dbKey []byte) error {
	if s.wasReadSuccessfully {
		return nil
	}
	if len(dbKey) == 0 {
		return errors.New("empty database key")
	}
	target, err := windows.UTF16PtrFromString(s.targetName)
	if err != nil {
		return err
	}
	userName, err := windows.UTF16PtrFromString("enpass-cli")
	if err != nil {
		return err
	}
	cred := winCredential{
		Type:               credTypeGeneric,
		TargetName:         target,
		CredentialBlobSize: uint32(len(dbKey)),
		CredentialBlob:     &dbKey[0],
		Persist:            credPersistLocalMachine,
		UserName:           userName,
	}
	r1, _, callErr := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if r1 == 0 {
		return fmt.Errorf("Windows Credential Manager write failed: %w", callErr)
	}
	return nil
}

func (s *windowsKeyringStore) Clean() error {
	s.wasReadSuccessfully = false
	target, err := windows.UTF16PtrFromString(s.targetName)
	if err != nil {
		return err
	}
	_, _, _ = procCredDelete.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0)
	return nil
}
