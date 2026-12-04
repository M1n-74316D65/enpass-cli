//go:build linux

package sshagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

type linuxPrompter struct{}

const linuxPromptTimeout = 2 * time.Minute

// DefaultPrompter returns the Linux desktop/askpass approval prompter.
func DefaultPrompter() Prompter {
	return linuxPrompter{}
}

func (linuxPrompter) Approve(req ApprovalRequest) error {
	msg := formatApprovalMessage(req)
	ctx, cancel := context.WithTimeout(context.Background(), linuxPromptTimeout)
	defer cancel()

	// 1. Honor explicit SSH_ASKPASS if set and executable.
	if askpass := os.Getenv("SSH_ASKPASS"); askpass != "" {
		if path, err := exec.LookPath(askpass); err == nil {
			cmd := exec.CommandContext(ctx, path, msg)
			cmd.Env = append(os.Environ(), "SSH_ASKPASS_PROMPT=confirm")
			if err := cmd.Run(); err != nil {
				return errors.New("request denied via SSH_ASKPASS")
			}
			return nil
		}
	}

	// 2. zenity
	if path, err := exec.LookPath("zenity"); err == nil {
		cmd := exec.CommandContext(ctx, path, "--question", "--no-markup", "--title=enpass-cli SSH Agent", "--text="+msg)
		if err := cmd.Run(); err != nil {
			return errors.New("request denied by user")
		}
		return nil
	}

	// 3. kdialog
	if path, err := exec.LookPath("kdialog"); err == nil {
		escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(msg)
		cmd := exec.CommandContext(ctx, path, "--title", "enpass-cli SSH Agent", "--yesno", escaped)
		if err := cmd.Run(); err != nil {
			return errors.New("request denied by user")
		}
		return nil
	}

	// 4. pinentry (Assuan CONFIRM protocol)
	if path, err := exec.LookPath("pinentry"); err == nil {
		escaped := escapeAssuan(msg)
		script := fmt.Sprintf("SETTITLE enpass-cli SSH Agent\nSETDESC %s\nSETOK Allow\nSETCANCEL Deny\nCONFIRM\nBYE\n", escaped)
		cmd := exec.CommandContext(ctx, path)
		cmd.Stdin = strings.NewReader(script)
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			return errors.New("request denied via pinentry")
		}
		return parsePinentryConfirmResponse(out.String())
	}

	return errors.New("no interactive prompt available (set SSH_ASKPASS, install zenity/kdialog/pinentry, or run with -approval=never/once)")
}
