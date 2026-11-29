//go:build windows

package sshagent

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32       = windows.NewLazySystemDLL("user32.dll")
	procMessageBoxW = modUser32.NewProc("MessageBoxW")
)

const (
	mbYesNo           = 0x00000004
	mbIconQuestion    = 0x00000020
	mbSetForeground   = 0x00010000
	mbTopMost         = 0x00040000
	idYes             = 6
)

type windowsPrompter struct{}

// DefaultPrompter returns the Windows native confirmation prompter.
func DefaultPrompter() Prompter {
	return windowsPrompter{}
}

func (windowsPrompter) Approve(req ApprovalRequest) error {
	title, err := windows.UTF16PtrFromString("enpass-cli SSH Agent")
	if err != nil {
		return err
	}
	text, err := windows.UTF16PtrFromString(formatApprovalMessage(req))
	if err != nil {
		return err
	}
	ret, _, _ := procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(text)),
		uintptr(unsafe.Pointer(title)),
		mbYesNo|mbIconQuestion|mbSetForeground|mbTopMost,
	)
	if ret != idYes {
		return errors.New("request denied by user")
	}
	return nil
}
