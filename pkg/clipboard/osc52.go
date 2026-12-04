package clipboard

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

func isRemoteTerminal() bool {
	return os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CONNECTION") != "" || os.Getenv("TMUX") != ""
}

// EncodeOSC52 returns the OSC 52 escape sequence for writing text to the local terminal clipboard.
// When inTmux is true, the sequence is wrapped in tmux DCS passthrough.
func EncodeOSC52(text string, inTmux bool) string {
	target := "c"
	if Primary {
		target = "p"
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(text))
	if inTmux {
		return fmt.Sprintf("\x1bPtmux;\x1b\x1b]52;%s;%s\x07\x1b\\", target, b64)
	}
	return fmt.Sprintf("\x1b]52;%s;%s\x07", target, b64)
}

func writeOSC52(text string) error {
	seq := EncodeOSC52(text, os.Getenv("TMUX") != "")
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err == nil {
		defer tty.Close()
		_, err = tty.WriteString(seq)
		return err
	}
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("cannot write OSC 52 sequence without a TTY")
	}
	_, err = os.Stdout.WriteString(seq)
	return err
}
