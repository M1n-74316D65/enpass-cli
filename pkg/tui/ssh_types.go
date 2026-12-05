package tui

import (
	"os/exec"
	"time"

	"github.com/hazcod/enpass-cli/pkg/sshagent"
)

// DoctorStatus represents the health severity of an ssh-doctor diagnostic check.
type DoctorStatus int

const (
	DoctorOK DoctorStatus = iota
	DoctorWarn
	DoctorFail
)

// DoctorCheck describes one diagnostic result shared between `ssh-doctor` and `ssh-ui`.
type DoctorCheck struct {
	Name   string
	Status DoctorStatus
	Detail string
	Hint   string
}

// SSHUIOptions configures the Bubble Tea SSH agent monitor and control UI.
type SSHUIOptions struct {
	SocketPath     string
	ControlPath    string
	SSHDir         string
	ConfigRules    []sshagent.KeyRuleConfig
	FetchStatus    func() (sshagent.ControlResponse, error)
	SendAction     func(req sshagent.ControlRequest) (sshagent.ControlResponse, error)
	RunDoctor      func() []DoctorCheck
	ReadSSHConfig  func() (string, error)
	ReadGitSignKey func() string
	SyncConfig     func(resp sshagent.ControlResponse) (managedPath string, count int, err error)
	PollInterval   time.Duration

	// Optional hooks for deterministic tests; nil uses real OS clipboard / exec.Command.
	clipboardWrite func(text string) error
	sshExecCmd     func(alias string) (*exec.Cmd, error)
}
