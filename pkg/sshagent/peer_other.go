//go:build !linux && (!darwin || !cgo) && !windows

package sshagent

import "net"

func inspectUnixPeer(_ net.Conn) (PeerInfo, error) {
	return PeerInfo{}, nil
}
