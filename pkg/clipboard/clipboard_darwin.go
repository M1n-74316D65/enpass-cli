//go:build darwin

package clipboard

import (
	atotto "github.com/atotto/clipboard"
)

func writeAll(text string, _ bool) error {
	if err := atotto.WriteAll(text); err != nil {
		if isRemoteTerminal() {
			return writeOSC52(text)
		}
		return err
	}
	return nil
}

func readAll() (string, error) {
	return atotto.ReadAll()
}
