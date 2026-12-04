//go:build openbsd || freebsd || netbsd

package clipboard

import (
	"fmt"
	"os/exec"
	"strings"
)

func writeAll(text string, _ bool) error {
	path, err := exec.LookPath("xclip")
	if err != nil {
		if isRemoteTerminal() {
			return writeOSC52(text)
		}
		return fmt.Errorf("failed to find xclip: %w", err)
	}

	sel := "clipboard"
	if Primary {
		sel = "primary"
	}

	c := exec.Command(path, "-i", "-selection", sel)
	c.Stdin = strings.NewReader(text)
	if err := c.Run(); err != nil {
		return fmt.Errorf("failed to run xclip: %w", err)
	}
	return nil
}

func readAll() (string, error) {
	path, err := exec.LookPath("xclip")
	if err != nil {
		return "", fmt.Errorf("failed to find xclip: %w", err)
	}
	sel := "clipboard"
	if Primary {
		sel = "primary"
	}
	out, err := exec.Command(path, "-o", "-selection", sel).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}
