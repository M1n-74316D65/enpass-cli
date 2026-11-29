//go:build !linux && !darwin && !windows

package daemon

import "net"

func verifySessionPeer(_ net.Conn) bool {
	return true
}
