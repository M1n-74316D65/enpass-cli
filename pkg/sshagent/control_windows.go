//go:build windows

package sshagent

import (
	"context"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

func dialControl(ctlPath string) (net.Conn, error) {
	timeout := 2 * time.Second
	return winio.DialPipe(ctlPath, &timeout)
}

func startControlListener(ctx context.Context, backend *EnpassAgent, agentSocketPath string) (func(), error) {
	ctlPath := ControlSocketPath(agentSocketPath)
	sddl, err := currentUserPipeSDDL()
	if err != nil {
		return nil, err
	}
	ln, err := winio.ListenPipe(ctlPath, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		return nil, err
	}
	go func() {
		_ = ServeControl(ctx, backend, ln)
	}()
	return func() {
		_ = ln.Close()
	}, nil
}

func verifyControlPeer(_ net.Conn) bool {
	// Windows named pipe access is already enforced at kernel level via currentUserPipeSDDL.
	return true
}
