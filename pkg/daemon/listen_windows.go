//go:build windows

package daemon

import (
	"fmt"
	"net"
	"os/exec"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func listenSession(pipePath string) (net.Listener, func(), error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)", user.User.Sid.String())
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

func detachDaemonProcess(cmd *exec.Cmd) {
	const detachedProcess = 0x00000008
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess}
}
