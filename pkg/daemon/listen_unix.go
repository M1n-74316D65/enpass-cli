//go:build !windows

package daemon

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

func platformDefaultSocketPath() string {
	if runtime.GOOS == "linux" {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
			return filepath.Join(xdg, "enpass-cli", "session.sock")
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), fmt.Sprintf("enpass-cli-%d", os.Getuid()), "session.sock")
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Caches", "enpass-cli", "session.sock")
	}
	return filepath.Join(home, ".enpass-cli", "session.sock")
}

func listenSession(socketPath string) (net.Listener, func(), error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("could not stat socket directory %q: %w", dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, nil, fmt.Errorf("socket directory %q is not a regular directory", dir)
	}
	if st, ok := dirInfo.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return nil, nil, fmt.Errorf("socket directory %q is owned by uid %d, expected %d", dir, st.Uid, os.Getuid())
		}
	}
	if dirInfo.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, nil, fmt.Errorf("could not tighten permissions on socket directory %q: %w", dir, err)
		}
	}

	if fi, err := os.Lstat(socketPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("refusing to remove non-socket file at %q", socketPath)
		}
		if c, derr := net.DialTimeout("unix", socketPath, 150*time.Millisecond); derr == nil {
			_ = c.Close()
			return nil, nil, fmt.Errorf("session daemon already listening on %q", socketPath)
		}
		if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("could not remove stale socket %q: %w", socketPath, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("could not stat socket path %q: %w", socketPath, err)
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
	}, nil
}

func dialSession(socketPath string) (net.Conn, error) {
	return net.DialTimeout("unix", socketPath, 300*time.Millisecond)
}

func verifySessionServer(conn net.Conn) bool {
	return verifySessionPeer(conn)
}

func detachDaemonProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
