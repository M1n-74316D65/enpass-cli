//go:build windows

package unlock

import "os"

func secureStoreUIDSubdir() string {
	return "enpass-cli"
}

func verifyPrivateDirOwner(_ os.FileInfo, _ string) error {
	return nil
}

func verifyPrivateFileOwner(_ os.FileInfo, _ string) error {
	return nil
}
