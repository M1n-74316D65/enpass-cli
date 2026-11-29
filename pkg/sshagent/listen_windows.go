//go:build windows

package sshagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/Microsoft/go-winio"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
)

const windowsOpenSSHPipe = `\\.\pipe\openssh-ssh-agent`

// DefaultSocketPath returns the standard Windows OpenSSH agent named pipe path.
func DefaultSocketPath() string {
	return windowsOpenSSHPipe
}

// ListenAndServe listens on the Windows OpenSSH named pipe (\\.\pipe\openssh-ssh-agent)
// restricted to the current user's SID via an SDDL security descriptor.
func ListenAndServe(ctx context.Context, backend *EnpassAgent, pipePath string, logger *logrus.Logger) error {
	if pipePath == "" {
		pipePath = windowsOpenSSHPipe
	}

	sddl, err := currentUserPipeSDDL()
	if err != nil {
		return fmt.Errorf("could not build named pipe security descriptor: %w", err)
	}

	ln, err := winio.ListenPipe(pipePath, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	})
	if err != nil {
		return fmt.Errorf(
			"could not listen on named pipe %q (if the built-in Windows ssh-agent service is running, stop/disable it first): %w",
			pipePath, err,
		)
	}

	defer func() {
		_ = ln.Close()
		backend.LockAgent()
	}()

	if stopCtl, ctlErr := startControlListener(ctx, backend, pipePath); ctlErr == nil {
		defer stopCtl()
	} else if logger != nil {
		logger.WithError(ctlErr).Warn("could not start ssh-agent control pipe")
	}

	backend.StartAutoLock(ctx)

	var (
		wg      sync.WaitGroup
		connsMu sync.Mutex
		conns   = make(map[net.Conn]struct{})
	)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		connsMu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, winio.ErrPipeListenerClosed) {
				wg.Wait()
				return nil
			}
			if logger != nil {
				logger.WithError(err).Warn("ssh-agent named pipe accept error")
			}
			continue
		}

		peer, peerErr := inspectWindowsPeer(conn)
		if peerErr != nil && logger != nil {
			logger.WithError(peerErr).Debug("could not inspect named pipe peer")
		}

		connsMu.Lock()
		conns[conn] = struct{}{}
		connsMu.Unlock()

		wg.Add(1)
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
					logger.WithError(err).WithField("peer", p.Summary()).Debug("ssh-agent pipe connection closed with error")
				}
			}
		}(conn, peer)
	}
}

func currentUserPipeSDDL() (string, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	// Protected DACL granting Generic All only to the current user's SID.
	return fmt.Sprintf("D:P(A;;GA;;;%s)", user.User.Sid.String()), nil
}
