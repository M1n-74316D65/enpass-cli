//go:build linux

package daemon

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func verifySessionPeer(conn net.Conn) bool {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	myUID := uint32(os.Getuid())
	allowed := false
	_ = raw.Control(func(fd uintptr) {
		if ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			allowed = ucred.Uid == myUID
		}
	})
	return allowed
}
