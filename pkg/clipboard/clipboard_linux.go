//go:build linux

package clipboard

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"

	atotto "github.com/atotto/clipboard"
)

func writeAll(text string, sensitive bool) error {
	// 1. Wayland: prefer wl-copy when WAYLAND_DISPLAY is active.
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		if path, err := exec.LookPath("wl-copy"); err == nil {
			args := []string{}
			if Primary {
				args = append(args, "--primary")
			}
			if sensitive && wlCopySupportsSensitive(path) {
				args = append(args, "--sensitive")
			}
			if text == "" {
				args = append(args, "--clear")
				return exec.Command(path, args...).Run()
			}
			cmd := exec.Command(path, args...)
			cmd.Stdin = strings.NewReader(text)
			if err := cmd.Run(); err == nil {
				return nil
			}
		}
	}

	// 2. X11: try xclip / xsel via atotto/clipboard when DISPLAY is set.
	if os.Getenv("DISPLAY") != "" {
		atotto.Primary = Primary
		if err := atotto.WriteAll(text); err == nil {
			return nil
		}
	}

	// 3. Headless SSH / tmux terminal fallback: OSC 52.
	if isRemoteTerminal() {
		return writeOSC52(text)
	}

	atotto.Primary = Primary
	return atotto.WriteAll(text)
}

func readAll() (string, error) {
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		if path, err := exec.LookPath("wl-paste"); err == nil {
			args := []string{"--no-newline"}
			if Primary {
				args = append(args, "--primary")
			}
			out, err := exec.Command(path, args...).Output()
			if err == nil {
				return string(out), nil
			}
			// wl-paste exits non-zero when clipboard is empty.
			return "", nil
		}
	}
	if os.Getenv("DISPLAY") != "" {
		atotto.Primary = Primary
		return atotto.ReadAll()
	}
	return "", fmt.Errorf("clipboard read unavailable (no WAYLAND_DISPLAY or DISPLAY)")
}

func wlCopySupportsSensitive(wlCopyPath string) bool {
	out, err := exec.Command(wlCopyPath, "--help").CombinedOutput()
	if err != nil {
		return false
	}
	return bytes.Contains(out, []byte("--sensitive"))
}
