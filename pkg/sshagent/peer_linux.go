//go:build linux

package sshagent

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

var thinWrapperNames = map[string]struct{}{
	"ssh": {}, "ssh-add": {}, "ssh-keygen": {}, "git": {}, "git-remote-ssh": {},
	"bash": {}, "zsh": {}, "fish": {}, "sh": {}, "dash": {}, "ash": {}, "ksh": {},
	"tmux": {}, "screen": {}, "sudo": {}, "env": {}, "xargs": {},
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

	var ucred *unix.Ucred
	var ctlErr error
	if err := raw.Control(func(fd uintptr) {
		ucred, ctlErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return PeerInfo{}, err
	}
	if ctlErr != nil {
		return PeerInfo{}, ctlErr
	}

	peer := PeerInfo{
		PID:      int(ucred.Pid),
		UID:      ucred.Uid,
		GID:      ucred.Gid,
		Verified: true,
	}

	if peer.PID <= 0 {
		return peer, nil
	}

	ppid, startTime, comm, err := readLinuxProcStat(peer.PID)
	if err != nil {
		return peer, nil
	}
	exePath, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", peer.PID))

	// Re-read starttime after reading exe to defend against PID reuse.
	_, startTime2, _, err := readLinuxProcStat(peer.PID)
	if err != nil || startTime2 != startTime {
		return peer, nil
	}

	peer.StartTime = startTime
	peer.ExePath = exePath
	leafName := comm
	if exePath != "" {
		leafName = filepath.Base(exePath)
	}

	// Walk ancestor process tree to identify the invoking terminal/IDE/GUI app.
	chain := []string{leafName}
	appName := ""
	appPath := ""
	var appStart int64
	foundNonWrapper := !isThinWrapper(leafName) && !isLinuxSubreaper(leafName)
	if foundNonWrapper {
		appName = leafName
		appPath = exePath
		appStart = startTime
	}

	childStart := startTime
	curPID := ppid
	for depth := 0; depth < 16 && curPID > 1; depth++ {
		nextPPID, st, pComm, err := readLinuxProcStat(curPID)
		if err != nil || st > childStart {
			break
		}
		pExe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", curPID))
		// Re-verify starttime against PID reuse.
		if _, st2, _, err2 := readLinuxProcStat(curPID); err2 != nil || st2 != st {
			break
		}
		name := pComm
		if pExe != "" {
			name = filepath.Base(pExe)
		}
		if isLinuxSubreaper(name) {
			break
		}
		chain = append([]string{name}, chain...)
		if !foundNonWrapper && !isThinWrapper(name) {
			appName = name
			appPath = pExe
			appStart = st
			foundNonWrapper = true
		}
		if nextPPID == curPID {
			break
		}
		childStart = st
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

func isLinuxSubreaper(name string) bool {
	switch strings.ToLower(strings.TrimPrefix(name, "-")) {
	case "systemd", "init":
		return true
	}
	return false
}

func isThinWrapper(name string) bool {
	_, ok := thinWrapperNames[strings.ToLower(strings.TrimPrefix(name, "-"))]
	return ok
}

// readLinuxProcStat parses /proc/<pid>/stat safely even when comm contains spaces or parens.
func readLinuxProcStat(pid int) (ppid int, startTime int64, comm string, err error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, "", err
	}
	s := string(data)
	lparen := strings.IndexByte(s, '(')
	rparen := strings.LastIndexByte(s, ')')
	if lparen < 0 || rparen <= lparen {
		return 0, 0, "", fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	comm = s[lparen+1 : rparen]
	fields := strings.Fields(s[rparen+1:])
	// After ") ", field[0]=state, field[1]=ppid, ..., field[19]=starttime (field 22 overall).
	if len(fields) < 20 {
		return 0, 0, comm, fmt.Errorf("short /proc/%d/stat", pid)
	}
	ppid, err = strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, comm, err
	}
	startTime, err = strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return 0, 0, comm, err
	}
	return ppid, startTime, comm, nil
}
