//go:build openbsd || freebsd || netbsd

package clipboard

import (
	"fmt"
	"os"
	"os/exec"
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

	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("failed to create xclip pipe: %w", err)
	}
	var perr error
	go func() {
		_, err := w.WriteString(text)
		if err != nil {
			perr = fmt.Errorf("failed to write to xclip: %w", err)
		}
		_ = w.Close()
	}()

	c := exec.Cmd{
		Path:  path,
		Args:  []string{path, "-i", "-selection", sel},
		Stdin: r,
	}
	if err := c.Run(); err != nil {
		return fmt.Errorf("failed to run xclip: %w", err)
	}
	return perr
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
