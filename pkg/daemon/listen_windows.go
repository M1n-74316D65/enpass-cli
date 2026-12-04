//go:build windows

package daemon

import (
	"fmt"
	"net"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

var (
	modKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procGetNamedPipeServerProcID = modKernel32.NewProc("GetNamedPipeServerProcessId")
)

type pipeFDHolder interface {
	Fd() uintptr
}

func platformDefaultSocketPath() string {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return `\\.\pipe\enpass-cli-session`
	}
	return `\\.\pipe\enpass-cli-session-` + user.User.Sid.String()
}

func listenSession(pipePath string) (net.Listener, func(), error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	sddl := fmt.Sprintf("D:P(D;;GA;;;NU)(A;;GA;;;%s)", user.User.Sid.String())
	ln, err := winio.ListenPipe(pipePath, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		return nil, nil, err
	}
	return ln, func() { _ = ln.Close() }, nil
}

func dialSession(pipePath string) (net.Conn, error) {
	timeout := 300 * time.Millisecond
	return winio.DialPipe(pipePath, &timeout)
}

func verifySessionPeer(_ net.Conn) bool {
	// Windows pipe DACL enforces current-user SID at connection time.
	return true
}

func verifySessionServer(conn net.Conn) bool {
	holder, ok := conn.(pipeFDHolder)
	if !ok {
		return false
	}
	var pid uint32
	r1, _, _ := procGetNamedPipeServerProcID.Call(holder.Fd(), uintptr(unsafe.Pointer(&pid)))
	if r1 == 0 || pid == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	var srvToken windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &srvToken); err != nil {
		return false
	}
	defer srvToken.Close()

	srvUser, err := srvToken.GetTokenUser()
	if err != nil {
		return false
	}
	myUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	return windows.EqualSid(srvUser.User.Sid, myUser.User.Sid)
}

func detachDaemonProcess(cmd *exec.Cmd) {
	const detachedProcess = 0x00000008
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess}
}
