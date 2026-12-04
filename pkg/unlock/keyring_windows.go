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
	maxWinCredBlobSize      = 2560
)

var (
	modAdvapi32       = windows.NewLazySystemDLL("advapi32.dll")
	modKernel32       = windows.NewLazySystemDLL("kernel32.dll")
	procCredReadW     = modAdvapi32.NewProc("CredReadW")
	procCredWriteW    = modAdvapi32.NewProc("CredWriteW")
	procCredDelete    = modAdvapi32.NewProc("CredDeleteW")
	procCredFree      = modAdvapi32.NewProc("CredFree")
	procRtlMoveMemory = modKernel32.NewProc("RtlMoveMemory")
)

type winCredentialRaw struct {
	Flags              uint32
	Type               uint32
	TargetName         uintptr
	Comment            uintptr
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     uintptr
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        uintptr
	UserName           uintptr
}

type winCredentialWrite struct {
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
	var credPtr uintptr
	r1, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)),
		credTypeGeneric,
		0,
		uintptr(unsafe.Pointer(&credPtr)),
	)
	if r1 == 0 {
		if errors.Is(callErr, windows.ERROR_NOT_FOUND) {
			return nil, nil
		}
		return nil, fmt.Errorf("Windows Credential Manager read failed: %w", callErr)
	}
	defer procCredFree.Call(credPtr)

	var raw winCredentialRaw
	_, _, _ = procRtlMoveMemory.Call(
		uintptr(unsafe.Pointer(&raw)),
		credPtr,
		unsafe.Sizeof(raw),
	)

	if raw.CredentialBlobSize == 0 || raw.CredentialBlob == 0 || raw.CredentialBlobSize > maxWinCredBlobSize {
		return nil, nil
	}
	out := make([]byte, raw.CredentialBlobSize)
	_, _, _ = procRtlMoveMemory.Call(
		uintptr(unsafe.Pointer(&out[0])),
		raw.CredentialBlob,
		uintptr(raw.CredentialBlobSize),
	)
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
	if len(dbKey) > maxWinCredBlobSize {
		return fmt.Errorf("database key exceeds Windows credential limit (%d bytes)", maxWinCredBlobSize)
	}
	target, err := windows.UTF16PtrFromString(s.targetName)
	if err != nil {
		return err
	}
	userName, err := windows.UTF16PtrFromString("enpass-cli")
	if err != nil {
		return err
	}
	cred := winCredentialWrite{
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
	r1, _, callErr := procCredDelete.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0)
	if r1 == 0 && !errors.Is(callErr, windows.ERROR_NOT_FOUND) {
		return fmt.Errorf("Windows Credential Manager delete failed: %w", callErr)
	}
	return nil
}
