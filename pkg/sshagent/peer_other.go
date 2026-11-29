//go:build !linux && !darwin && !windows

package sshagent

import "net"

func inspectUnixPeer(_ net.Conn) (PeerInfo, error) {
	return PeerInfo{}, nil
}
