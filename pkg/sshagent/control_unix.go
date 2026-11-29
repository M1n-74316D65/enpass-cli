//go:build !windows

package sshagent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"time"
)

func dialControl(ctlPath string) (net.Conn, error) {
	return net.DialTimeout("unix", ctlPath, 2*time.Second)
}

func startControlListener(ctx context.Context, backend *EnpassAgent, agentSocketPath string) (func(), error) {
	ctlPath := ControlSocketPath(agentSocketPath)
	if err := ensurePrivateDir(filepath.Dir(ctlPath)); err != nil {
		return nil, err
	}
	if err := cleanStaleSocket(ctlPath); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", ctlPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(ctlPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(ctlPath)
		return nil, err
	}
	go func() {
		_ = ServeControl(ctx, backend, ln)
	}()
	return func() {
		_ = ln.Close()
		_ = os.Remove(ctlPath)
	}, nil
}

func verifyControlPeer(c net.Conn) bool {
	myUID := uint32(os.Getuid())
	if peer, err := inspectUnixPeer(c); err == nil && peer.Verified && peer.UID != myUID {
		return false
	}
	return true
}
