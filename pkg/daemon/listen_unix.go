//go:build !windows

package daemon

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func listenSession(socketPath string) (net.Listener, func(), error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	_ = os.Chmod(dir, 0o700)

	if _, err := os.Lstat(socketPath); err == nil {
		if c, derr := net.DialTimeout("unix", socketPath, 150*time.Millisecond); derr == nil {
			_ = c.Close()
			return nil, nil, fmt.Errorf("session daemon already listening on %q", socketPath)
		}
		_ = os.Remove(socketPath)
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, nil, err
	}
	return ln, func() {
		_ = ln.Close()
		_ = os.Remove(socketPath)
	}, nil
}

func dialSession(socketPath string) (net.Conn, error) {
	return net.DialTimeout("unix", socketPath, 300*time.Millisecond)
}

func detachDaemonProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
