//go:build windows

package clipboard

import (
	atotto "github.com/atotto/clipboard"
)

func writeAll(text string, _ bool) error {
	return atotto.WriteAll(text)
}

func readAll() (string, error) {
	return atotto.ReadAll()
}
