//go:build !windows

package sshagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh/agent"
)

// DefaultSocketPath returns the default Unix domain socket path for the agent.
func DefaultSocketPath() string {
	if runtime.GOOS == "linux" {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
			return filepath.Join(xdg, "enpass-cli", "agent.sock")
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), fmt.Sprintf("enpass-cli-%d", os.Getuid()), "agent.sock")
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Caches", "enpass-cli", "agent.sock")
	}
	return filepath.Join(home, ".enpass-cli", "agent.sock")
}

// ListenAndServe binds a 0600 Unix domain socket inside a verified 0700 directory
// and serves the SSH agent protocol until ctx is canceled.
func ListenAndServe(ctx context.Context, backend *EnpassAgent, socketPath string, logger *logrus.Logger) error {
	if socketPath == "" {
		socketPath = DefaultSocketPath()
	}
	socketPath = ExpandPath(socketPath)

	dir := filepath.Dir(socketPath)
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}

	if err := cleanStaleSocket(socketPath); err != nil {
		return err
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("could not listen on unix socket %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return fmt.Errorf("could not set permissions on socket %q: %w", socketPath, err)
	}

	defer func() {
		_ = ln.Close()
		backend.LockAgent()
	}()

	if stopCtl, ctlErr := startControlListener(ctx, backend, socketPath); ctlErr == nil {
		defer stopCtl()
	} else if logger != nil {
		logger.WithError(ctlErr).Warn("could not start ssh-agent control socket")
	}

	backend.StartAutoLock(ctx)
	backend.notifyListening()

	var (
		wg      sync.WaitGroup
		connsMu sync.Mutex
		closing bool
		conns   = make(map[net.Conn]struct{})
	)

	go func() {
		<-ctx.Done()
		connsMu.Lock()
		closing = true
		_ = ln.Close()
		for c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
	}()

	myUID := uint32(os.Getuid())
	backoff := 5 * time.Millisecond

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			if logger != nil {
				logger.WithError(err).Warn("ssh-agent accept error")
			}
			select {
			case <-ctx.Done():
				wg.Wait()
				return nil
			case <-time.After(backoff):
			}
			if backoff < 100*time.Millisecond {
				backoff *= 2
			}
			continue
		}
		backoff = 5 * time.Millisecond

		peer, peerErr := inspectUnixPeer(conn)
		if peerErr != nil && logger != nil {
			logger.WithError(peerErr).Debug("could not inspect peer credentials")
		}
		if peerErr != nil || !peer.Verified || peer.UID != myUID {
			if logger != nil {
				logger.WithFields(logrus.Fields{
					"verified": peer.Verified,
					"peer_uid": peer.UID,
					"my_uid":   myUID,
				}).Warn("rejecting ssh-agent connection with unverified or mismatched UID")
			}
			_ = conn.Close()
			continue
		}

		connsMu.Lock()
		if closing {
			connsMu.Unlock()
			_ = conn.Close()
			wg.Wait()
			return nil
		}
		conns[conn] = struct{}{}
		wg.Add(1)
		connsMu.Unlock()

		go func(c net.Conn, p PeerInfo) {
			defer wg.Done()
			defer func() {
				connsMu.Lock()
				delete(conns, c)
				connsMu.Unlock()
				_ = c.Close()
			}()

			ca := backend.NewConnAgent(p)
			if err := agent.ServeAgent(ca, c); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				if logger != nil {
					logger.WithError(err).WithField("peer", p.Summary()).Debug("ssh-agent connection closed with error")
				}
			}
		}(conn, peer)
	}
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("could not create socket directory %q: %w", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("could not stat socket directory %q: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("socket parent %q is not a regular directory", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return fmt.Errorf("socket directory %q is owned by uid %d, expected %d", dir, st.Uid, os.Getuid())
		}
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("could not tighten permissions on socket directory %q: %w", dir, err)
		}
	}
	return nil
}

func cleanStaleSocket(socketPath string) error {
	info, err := os.Lstat(socketPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("could not stat existing socket path %q: %w", socketPath, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to remove non-socket file at %q", socketPath)
	}
	// Probe whether an active agent is already listening.
	conn, err := net.DialTimeout("unix", socketPath, 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("another ssh-agent is already listening on %q", socketPath)
	}
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("could not remove stale socket %q: %w", socketPath, err)
	}
	return nil
}
