package clipboard

import (
	"encoding/base64"
	"fmt"
	"os"
)

func isRemoteTerminal() bool {
	return os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CONNECTION") != "" || os.Getenv("TMUX") != ""
}

// EncodeOSC52 returns the OSC 52 escape sequence for writing text to the local terminal clipboard.
// When inTmux is true, the sequence is wrapped in tmux DCS passthrough.
func EncodeOSC52(text string, inTmux bool) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(text))
	if inTmux {
		return fmt.Sprintf("\x1bPtmux;\x1b\x1b]52;c;%s\x07\x1b\\", b64)
	}
	return fmt.Sprintf("\x1b]52;c;%s\x07", b64)
}

func writeOSC52(text string) error {
	seq := EncodeOSC52(text, os.Getenv("TMUX") != "")
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err == nil {
		defer tty.Close()
		_, err = tty.WriteString(seq)
		return err
	}
	_, err = os.Stdout.WriteString(seq)
	return err
}
