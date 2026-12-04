package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hazcod/enpass-cli/pkg/config"
	"github.com/hazcod/enpass-cli/pkg/daemon"
	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/hazcod/enpass-cli/pkg/sshagent"
	"github.com/sirupsen/logrus"
)

func runSessionDaemonCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdSessionDaemon, flag.ExitOnError)
	sock := fs.String("socket", daemon.DefaultSocketPath(), "Session daemon socket path.")
	if err := fs.Parse(args.filters); err != nil {
		logger.WithError(err).Fatal("could not parse _session-daemon flags")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := daemon.NewServer()
	if err := srv.Serve(ctx, *sock); err != nil {
		logger.WithError(err).Fatal("session daemon failed")
	}
}

func runUnlockCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdUnlock, flag.ExitOnError)
	timeout := fs.Duration("timeout", 4*time.Hour, "Auto-lock TTL for the unlocked session (0 disables).")
	sock := fs.String("socket", daemon.DefaultSocketPath(), "Session daemon socket path.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse unlock flags")
	}

	var targets []config.VaultConfig
	if *args.vaultPath != "" {
		vc, err := args.cfg.ResolveVault(*args.vaultPath)
		if err != nil {
			logger.WithError(err).Fatal("could not resolve vault")
		}
		targets = []config.VaultConfig{vc}
	} else if args.cfg != nil && len(args.cfg.Vaults) > 0 {
		targets = args.cfg.Vaults
	} else {
		vc, err := args.cfg.ResolveVault("")
		if err != nil {
			logger.WithError(err).Fatal("could not resolve vault")
		}
		targets = []config.VaultConfig{vc}
	}

	client := daemon.NewClient(*sock)
	if err := client.EnsureRunning(); err != nil {
		logger.WithError(err).Fatal("could not start session daemon")
	}

	for _, vc := range targets {
		v, err := enpass.NewVault(vc.Path, logger.Level)
		if err != nil {
			logger.WithError(err).Fatalf("could not initialize vault %q", vc.Name)
		}
		creds, store := resolveVaultCredentials(logger, args, vc)
		if err := v.OpenReadOnly(creds); err != nil {
			logger.WithError(err).Fatalf("could not unlock vault %q", vc.Name)
		}
		v.Close()
		if store != nil {
			_ = store.Write(creds.DBKey)
		}
		if err := client.PutDBKey(vc.Path, creds.DBKey, *timeout); err != nil {
			logger.WithError(err).Fatalf("could not cache session key for %q", vc.Name)
		}
		fmt.Printf("Unlocked vault %q (%s) for %s\n", vc.Name, vc.Path, *timeout)
	}
}

func runLockCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdLock, flag.ExitOnError)
	sock := fs.String("socket", daemon.DefaultSocketPath(), "Session daemon socket path.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse lock flags")
	}

	client := daemon.NewClient(*sock)
	lockedSession := false
	if client.Ping() {
		if err := client.Lock(""); err != nil {
			logger.WithError(err).Warn("could not lock session daemon")
		} else {
			lockedSession = true
		}
	}

	// Also lock running ssh-agent if reachable.
	lockedAgent := false
	agentSock := resolveAgentSocketForCLI(args, "")
	if resp, err := sshagent.SendControlCommand(sshagent.ControlSocketPath(agentSock), "lock"); err == nil && resp.OK {
		lockedAgent = true
	}

	if !lockedSession && !lockedAgent {
		fmt.Println("No active unlocked session or SSH agent found.")
		return
	}
	if lockedSession {
		fmt.Println("Locked CLI session daemon.")
	}
	if lockedAgent {
		fmt.Println("Locked SSH agent.")
	}
}

func runStatusCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdStatus, flag.ExitOnError)
	sock := fs.String("socket", daemon.DefaultSocketPath(), "Session daemon socket path.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse status flags")
	}

	type combinedStatus struct {
		SessionRunning bool                        `json:"session_running"`
		SessionVaults  []daemon.VaultSessionStatus `json:"session_vaults,omitempty"`
		SSHAgent       *sshagent.ControlResponse   `json:"ssh_agent,omitempty"`
	}

	var st combinedStatus
	client := daemon.NewClient(*sock)
	if vaults, err := client.Status(); err == nil {
		st.SessionRunning = true
		st.SessionVaults = vaults
	}

	agentSock := resolveAgentSocketForCLI(args, "")
	if resp, err := sshagent.SendControlCommand(sshagent.ControlSocketPath(agentSock), "status"); err == nil && resp.OK {
		st.SSHAgent = &resp
	}

	if *args.jsonOutput {
		out, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(out))
		return
	}

	if st.SessionRunning {
		fmt.Printf("Session daemon: running (%d unlocked vault(s))\n", len(st.SessionVaults))
		for _, v := range st.SessionVaults {
			rem := "no expiry"
			if !v.ExpiresAt.IsZero() {
				rem = (time.Duration(v.RemainingMS) * time.Millisecond).Round(time.Second).String() + " left"
			}
			fmt.Printf("  - %s (%s)\n", v.VaultPath, rem)
		}
	} else {
		fmt.Println("Session daemon: not running (run 'enpass-cli unlock')")
	}

	if st.SSHAgent != nil {
		state := "unlocked"
		if st.SSHAgent.Locked {
			state = "locked"
		}
		fmt.Printf("SSH agent: %s (%d key(s), approval=%s, uptime=%s)\n",
			state, st.SSHAgent.KeyCount, st.SSHAgent.ApprovalMode, st.SSHAgent.Uptime)
	} else {
		fmt.Println("SSH agent: not running")
	}
}
