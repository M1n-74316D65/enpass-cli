//go:build !linux && !darwin && !windows && !openbsd && !freebsd && !netbsd

package clipboard

import "errors"

func writeAll(text string, _ bool) error {
	if isRemoteTerminal() {
		return writeOSC52(text)
	}
	return errors.New("clipboard is not supported on this operating system")
}

func readAll() (string, error) {
	return "", errors.New("clipboard reading is not supported on this operating system")
}
