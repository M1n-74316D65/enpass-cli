//go:build windows

package sshagent

import (
	"net"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procGetNamedPipeClientProcID = modKernel32.NewProc("GetNamedPipeClientProcessId")
)

var windowsThinWrappers = map[string]struct{}{
	"ssh.exe": {}, "ssh-add.exe": {}, "ssh-keygen.exe": {}, "git.exe": {},
	"cmd.exe": {}, "powershell.exe": {}, "pwsh.exe": {}, "bash.exe": {}, "sh.exe": {},
}

type fdHolder interface {
	Fd() uintptr
}

func inspectWindowsPeer(conn net.Conn) (PeerInfo, error) {
	holder, ok := conn.(fdHolder)
	if !ok {
		return PeerInfo{}, nil
	}

	var pid uint32
	r1, _, err := procGetNamedPipeClientProcID.Call(holder.Fd(), uintptr(unsafe.Pointer(&pid)))
	if r1 == 0 {
		return PeerInfo{}, err
	}

	peer := PeerInfo{
		PID:      int(pid),
		Verified: true,
	}

	exePath, startTime := windowsProcInfo(pid)
	peer.ExePath = exePath
	peer.StartTime = startTime
	leaf := filepath.Base(exePath)
	if leaf == "." || leaf == "" {
		return peer, nil
	}
	peer.AppName = leaf
	peer.AppPath = exePath
	peer.AppStartTime = startTime
	peer.ProcessChain = []string{leaf}

	// Best-effort parent walk using CreateToolhelp32Snapshot.
	parents := windowsProcessParents()
	foundNonWrapper := !isWindowsThinWrapper(leaf)
	childStart := startTime
	cur := pid
	for depth := 0; depth < 16; depth++ {
		ppid, ok := parents[cur]
		if !ok || ppid == 0 || ppid == cur {
			break
		}
		pPath, pStart := windowsProcInfo(ppid)
		if pStart > 0 && childStart > 0 && pStart > childStart {
			break
		}
		name := filepath.Base(pPath)
		if name != "" && name != "." {
			peer.ProcessChain = append([]string{name}, peer.ProcessChain...)
			if !foundNonWrapper && !isWindowsThinWrapper(name) {
				peer.AppName = name
				peer.AppPath = pPath
				peer.AppStartTime = pStart
				foundNonWrapper = true
			}
		}
		if pStart > 0 {
			childStart = pStart
		}
		cur = ppid
	}
	return peer, nil
}

func windowsProcInfo(pid uint32) (string, int64) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", 0
	}
	defer windows.CloseHandle(h)

	var creation, exit, kernel, user windows.Filetime
	var startTime int64
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err == nil {
		ft := (uint64(creation.HighDateTime) << 32) | uint64(creation.LowDateTime)
		if ft > 0 {
			startTime = int64(ft & 0x7fffffffffffffff)
		}
	}

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", startTime
	}
	return windows.UTF16ToString(buf[:size]), startTime
}

func windowsProcessParents() map[uint32]uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	parents := make(map[uint32]uint32)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return parents
	}
	for {
		parents[entry.ProcessID] = entry.ParentProcessID
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return parents
}

func isWindowsThinWrapper(name string) bool {
	_, ok := windowsThinWrappers[strings.ToLower(name)]
	return ok
}
