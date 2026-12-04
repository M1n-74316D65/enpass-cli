//go:build darwin && cgo

package sshagent

/*
#include <libproc.h>
#include <stdlib.h>

static int enpasscli_proc_pidpath(int pid, char *buf, int bufSize) {
	return proc_pidpath(pid, buf, (uint32_t)bufSize);
}
*/
import "C"

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

var darwinThinWrappers = map[string]struct{}{
	"ssh": {}, "ssh-add": {}, "ssh-keygen": {}, "git": {}, "git-remote-ssh": {},
	"bash": {}, "zsh": {}, "fish": {}, "sh": {}, "login": {}, "tmux": {}, "screen": {},
	"env": {}, "sudo": {},
}

func isDarwinSubreaper(name string) bool {
	switch strings.ToLower(strings.TrimPrefix(name, "-")) {
	case "launchd", "init":
		return true
	}
	return false
}

func inspectUnixPeer(conn net.Conn) (PeerInfo, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerInfo{}, fmt.Errorf("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return PeerInfo{}, err
	}

	var pid int
	var xucred *unix.Xucred
	var pidErr, credErr error
	if err := raw.Control(func(fd uintptr) {
		pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		xucred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return PeerInfo{}, err
	}
	if credErr != nil {
		return PeerInfo{}, credErr
	}

	peer := PeerInfo{
		PID:      pid,
		UID:      xucred.Uid,
		Verified: true,
	}
	if xucred.Ngroups > 0 {
		peer.GID = xucred.Groups[0]
	}
	if pidErr != nil || pid <= 0 {
		return peer, nil
	}

	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return peer, nil
	}
	startTime := kp.Proc.P_starttime.Sec*1_000_000 + int64(kp.Proc.P_starttime.Usec)
	exePath := darwinProcPath(pid)

	// Re-verify start time to defend against PID reuse.
	kp2, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return peer, nil
	}
	startTime2 := kp2.Proc.P_starttime.Sec*1_000_000 + int64(kp2.Proc.P_starttime.Usec)
	if startTime2 != startTime {
		return peer, nil
	}

	peer.StartTime = startTime
	peer.ExePath = exePath

	leafName := darwinAppOrBase(exePath, darwinComm(kp))
	chain := []string{leafName}
	appName := ""
	appPath := ""
	var appStart int64
	foundNonWrapper := !isDarwinThinWrapper(leafName) && !isDarwinSubreaper(leafName)
	if foundNonWrapper {
		appName = leafName
		appPath = exePath
		appStart = startTime
	}

	childStart := startTime
	curPID := int(kp.Eproc.Ppid)
	for depth := 0; depth < 16 && curPID > 1; depth++ {
		pkp, err := unix.SysctlKinfoProc("kern.proc.pid", curPID)
		if err != nil {
			break
		}
		pStart := pkp.Proc.P_starttime.Sec*1_000_000 + int64(pkp.Proc.P_starttime.Usec)
		if pStart > childStart {
			// Parent cannot start after child; stop walk on PID reuse.
			break
		}
		pPath := darwinProcPath(curPID)
		name := darwinAppOrBase(pPath, darwinComm(pkp))
		if isDarwinSubreaper(name) {
			break
		}
		chain = append([]string{name}, chain...)
		if !foundNonWrapper && !isDarwinThinWrapper(name) {
			appName = name
			appPath = pPath
			appStart = pStart
			foundNonWrapper = true
		}
		nextPPID := int(pkp.Eproc.Ppid)
		if nextPPID == curPID {
			break
		}
		childStart = pStart
		curPID = nextPPID
	}

	if appName == "" {
		appName = leafName
		appPath = exePath
		appStart = startTime
	}

	peer.AppName = appName
	peer.AppPath = appPath
	peer.AppStartTime = appStart
	peer.ProcessChain = chain
	return peer, nil
}

func darwinProcPath(pid int) string {
	var buf [4096]byte
	n := C.enpasscli_proc_pidpath(C.int(pid), (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)))
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

func darwinComm(kp *unix.KinfoProc) string {
	raw := kp.Proc.P_comm[:]
	b := make([]byte, 0, len(raw))
	for _, c := range raw {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

func darwinAppOrBase(exePath, comm string) string {
	if exePath != "" {
		// Extract macOS .app bundle display name if present, e.g. /Applications/iTerm.app/...
		if idx := strings.Index(exePath, ".app/"); idx > 0 {
			return filepath.Base(exePath[:idx])
		}
		return filepath.Base(exePath)
	}
	return comm
}

func isDarwinThinWrapper(name string) bool {
	_, ok := darwinThinWrappers[strings.ToLower(strings.TrimPrefix(name, "-"))]
	return ok
}
