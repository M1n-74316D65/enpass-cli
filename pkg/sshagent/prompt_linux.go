//go:build linux

package sshagent

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type linuxPrompter struct{}

// DefaultPrompter returns the Linux desktop/askpass approval prompter.
func DefaultPrompter() Prompter {
	return linuxPrompter{}
}

func (linuxPrompter) Approve(req ApprovalRequest) error {
	msg := formatApprovalMessage(req)

	// 1. Honor explicit SSH_ASKPASS if set and executable.
	if askpass := os.Getenv("SSH_ASKPASS"); askpass != "" {
		if path, err := exec.LookPath(askpass); err == nil {
			cmd := exec.Command(path, msg)
			if err := cmd.Run(); err != nil {
				return errors.New("request denied via SSH_ASKPASS")
			}
			return nil
		}
	}

	// 2. zenity
	if path, err := exec.LookPath("zenity"); err == nil {
		cmd := exec.Command(path, "--question", "--title=enpass-cli SSH Agent", "--text="+msg)
		if err := cmd.Run(); err != nil {
			return errors.New("request denied by user")
		}
		return nil
	}

	// 3. kdialog
	if path, err := exec.LookPath("kdialog"); err == nil {
		cmd := exec.Command(path, "--title", "enpass-cli SSH Agent", "--yesno", msg)
		if err := cmd.Run(); err != nil {
			return errors.New("request denied by user")
		}
		return nil
	}

	// 4. pinentry (Assuan CONFIRM protocol)
	if path, err := exec.LookPath("pinentry"); err == nil {
		escaped := strings.ReplaceAll(msg, "\n", "%0A")
		script := fmt.Sprintf("SETTITLE enpass-cli SSH Agent\nSETDESC %s\nSETOK Allow\nSETCANCEL Deny\nCONFIRM\nBYE\n", escaped)
		cmd := exec.Command(path)
		cmd.Stdin = strings.NewReader(script)
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil || !strings.Contains(out.String(), "\nOK") {
			return errors.New("request denied via pinentry")
		}
		return nil
	}

	return errors.New("no interactive prompt available (set SSH_ASKPASS, install zenity/kdialog/pinentry, or run with -approval=never/once)")
}
