//go:build !windows

package unlock

import (
	"fmt"
	"os"
	"syscall"
)

func secureStoreUIDSubdir() string {
	return fmt.Sprintf("enpass-cli-%d", os.Getuid())
}

func verifyPrivateDirOwner(info os.FileInfo, dir string) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return fmt.Errorf("store directory %q is owned by uid %d, expected %d", dir, st.Uid, os.Getuid())
		}
	}
	return nil
}

func verifyPrivateFileOwner(info os.FileInfo, path string) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return fmt.Errorf("store file %q is owned by uid %d, expected %d", path, st.Uid, os.Getuid())
		}
	}
	return nil
}
