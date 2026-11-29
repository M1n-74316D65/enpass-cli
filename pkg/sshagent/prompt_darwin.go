//go:build darwin

package sshagent

import "github.com/hazcod/enpass-cli/pkg/unlock"

type darwinPrompter struct{}

// DefaultPrompter returns the macOS Touch ID / Apple Watch / device passcode prompter.
func DefaultPrompter() Prompter {
	return darwinPrompter{}
}

func (darwinPrompter) Approve(req ApprovalRequest) error {
	return unlock.AuthenticateBiometric(formatApprovalMessage(req), true)
}
