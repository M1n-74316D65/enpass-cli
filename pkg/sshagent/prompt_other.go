//go:build !darwin && !linux && !windows

package sshagent

import "errors"

type noopDenyPrompter struct{}

// DefaultPrompter fails closed on platforms without an interactive prompt implementation.
func DefaultPrompter() Prompter {
	return noopDenyPrompter{}
}

func (noopDenyPrompter) Approve(_ ApprovalRequest) error {
	return errors.New("interactive SSH agent approval is not supported on this platform (use -approval=never or -approval=once)")
}
