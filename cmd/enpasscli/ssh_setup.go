package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/hazcod/enpass-cli/pkg/config"
	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/hazcod/enpass-cli/pkg/sshagent"
	"github.com/hazcod/enpass-cli/pkg/tui"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

func resolveAgentSocketForCLI(args *Args, flagSocket string) string {
	if flagSocket != "" {
		return config.ExpandPath(flagSocket)
	}
	if env := os.Getenv("ENPASS_SSH_AUTH_SOCK"); env != "" {
		return config.ExpandPath(env)
	}
	if args.cfg != nil && args.cfg.SSHAgent.Socket != "" {
		return args.cfg.SSHAgent.Socket
	}
	if cfgPath := sshagent.DefaultConfigPath(); cfgPath != "" {
		if cfg, err := sshagent.LoadConfig(cfgPath); err == nil && cfg.Socket != "" {
			return cfg.Socket
		}
	}
	return sshagent.DefaultSocketPath()
}

func runSSHControlAction(logger *logrus.Logger, args *Args, action string) {
	fs := flag.NewFlagSet(args.command, flag.ExitOnError)
	socketFlag := fs.String("socket", "", "SSH agent socket path.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse flags")
	}

	sock := resolveAgentSocketForCLI(args, *socketFlag)
	ctl := sshagent.ControlSocketPath(sock)
	resp, err := sshagent.SendControlCommand(ctl, action)
	if err != nil {
		logger.WithError(err).Fatal("ssh-agent control request failed (is 'enpasscli ssh-agent' running?)")
	}
	if !resp.OK {
		logger.Fatalf("ssh-agent %s failed: %s", action, resp.Error)
	}

	if *args.jsonOutput {
		out, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Println(string(out))
		return
	}

	state := "unlocked"
	if resp.Locked {
		state = "locked"
	}
	fmt.Printf("SSH Agent: %s  (keys: %d, approval: %s, auto-lock: %s, uptime: %s)\n",
		state, resp.KeyCount, resp.ApprovalMode, resp.AutoLock, resp.Uptime)
	for _, k := range resp.Keys {
		v := ""
		if k.Vault != "" {
			v = k.Vault + "/"
		}
		fmt.Printf("  - %s%s  (%s)  %s\n", v, k.Title, k.KeyType, k.Fingerprint)
	}
	if len(resp.RecentEvents) > 0 {
		fmt.Println("Recent signing activity:")
		for _, ev := range resp.RecentEvents {
			decision := "ALLOW"
			if !ev.Allowed {
				decision = "DENY"
			}
			fwd := ""
			if ev.Forwarded {
				fwd = " [forwarded]"
			}
			fmt.Printf("  %s  %-5s  key=%q  caller=%q%s\n",
				ev.Timestamp.Format(time.RFC3339), decision, ev.KeyTitle, ev.Caller, fwd)
		}
	}
}

func runSSHSyncConfigCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdSSHSyncConfig, flag.ExitOnError)
	socketFlag := fs.String("socket", "", "SSH agent socket path.")
	sshDirFlag := fs.String("ssh-dir", "", "Target ~/.ssh directory (defaults to ~/.ssh).")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse ssh-sync-config flags")
	}

	keys, rules := loadAllConfiguredSSHKeys(logger, args)
	sock := resolveAgentSocketForCLI(args, *socketFlag)
	managedPath, count, err := sshagent.SyncSSHConfig(keys, rules, sock, config.ExpandPath(*sshDirFlag))
	if err != nil {
		logger.WithError(err).Fatal("could not sync ~/.ssh/enpass/config")
	}
	fmt.Printf("Synced %d SSH key(s) and wrote %s\n", count, managedPath)
}

func extractSSHKeyRules(cfg *config.Config) []sshagent.KeyRuleConfig {
	if cfg == nil || len(cfg.SSHKeys) == 0 {
		return nil
	}
	rules := make([]sshagent.KeyRuleConfig, 0, len(cfg.SSHKeys))
	for _, r := range cfg.SSHKeys {
		rules = append(rules, sshagent.KeyRuleConfig{
			Item:     r.Item,
			Vault:    r.Vault,
			Tag:      r.Tag,
			Category: r.Category,
			Hosts:    r.Hosts,
			HostName: r.HostName,
			User:     r.User,
			Port:     r.Port,
		})
	}
	return rules
}

func loadAllConfiguredSSHKeys(logger *logrus.Logger, args *Args) ([]sshagent.LoadedKey, []sshagent.KeyRuleConfig) {
	var allKeys []sshagent.LoadedKey
	rules := extractSSHKeyRules(args.cfg)

	var vaults []config.VaultConfig
	if *args.vaultPath != "" {
		vc, err := args.cfg.ResolveVault(*args.vaultPath)
		if err != nil {
			logger.WithError(err).Fatal("could not resolve vault")
		}
		vaults = []config.VaultConfig{vc}
	} else if args.cfg != nil && len(args.cfg.Vaults) > 0 {
		vaults = args.cfg.Vaults
	} else {
		vc, err := args.cfg.ResolveVault("")
		if err != nil {
			logger.WithError(err).Fatal("could not resolve vault")
		}
		vaults = []config.VaultConfig{vc}
	}

	for _, vc := range vaults {
		v, err := enpass.NewVault(vc.Path, logger.Level)
		if err != nil {
			logger.WithError(err).Fatalf("could not initialize vault %q", vc.Name)
		}
		creds, store := resolveVaultCredentials(logger, args, vc)
		if err := v.OpenReadOnly(creds); err != nil {
			logger.WithError(err).Fatalf("could not open vault %q", vc.Name)
		}
		if store != nil {
			_ = store.Write(creds.DBKey)
		}
		keys, err := sshagent.LoadKeysFromVault(v, sshagent.LoadOptions{VaultName: vc.Name})
		v.Close()
		if err != nil {
			logger.WithError(err).Fatalf("could not load SSH keys from vault %q", vc.Name)
		}
		allKeys = append(allKeys, keys...)
	}

	return sshagent.ApplyKeyRules(allKeys, rules), rules
}

func runSSHGitSetupCommand(logger *logrus.Logger, vault *enpass.Vault, args *Args) {
	fs := flag.NewFlagSet(cmdSSHGitSetup, flag.ExitOnError)
	local := fs.Bool("local", false, "Configure only the current Git repository (--local instead of --global).")
	email := fs.String("email", "", "Email identity for allowed_signers (defaults to git config user.email).")
	socketFlag := fs.String("socket", "", "SSH agent socket path.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse ssh-git-setup flags")
	}

	var opts sshagent.LoadOptions
	if fs.NArg() > 0 {
		opts.Items = fs.Args()
	}
	keys, err := sshagent.LoadKeysFromVault(vault, opts)
	if err != nil || len(keys) == 0 {
		logger.Fatal("no matching SSH key found in vault")
	}
	if len(keys) > 1 {
		titles := make([]string, 0, len(keys))
		for _, k := range keys {
			titles = append(titles, fmt.Sprintf("%q (%s)", k.ItemTitle, k.Fingerprint))
		}
		logger.Fatalf("multiple SSH keys match (%s); specify a unique key title or UUID", strings.Join(titles, ", "))
	}
	chosen := keys[0]
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(chosen.PublicKey)))

	gitBin, err := exec.LookPath("git")
	if err != nil {
		logger.Fatal("git not found in PATH")
	}

	scopeFlag := "--global"
	if *local {
		scopeFlag = "--local"
	}

	userEmail := strings.TrimSpace(*email)
	if userEmail == "" {
		if out, err := exec.Command(gitBin, "config", "user.email").Output(); err == nil {
			userEmail = strings.TrimSpace(string(out))
		}
	}
	if strings.IndexFunc(userEmail, func(r rune) bool { return unicode.IsSpace(r) || r < 0x20 || r == 0x7f }) >= 0 {
		logger.Fatalf("invalid email %q: must not contain whitespace or control characters", userEmail)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		logger.WithError(err).Fatal("could not determine home directory")
	}
	enpassSSHDir := filepath.Join(home, ".ssh", "enpass")
	if err := os.MkdirAll(enpassSSHDir, 0o700); err != nil {
		logger.WithError(err).Fatal("could not create ~/.ssh/enpass")
	}

	// Write allowed_signers if email is known.
	allowedPath := filepath.Join(enpassSSHDir, "allowed_signers")
	if userEmail != "" {
		entry := fmt.Sprintf("%s %s", userEmail, pubLine)
		existingBytes, err := os.ReadFile(allowedPath)
		if err != nil && !os.IsNotExist(err) {
			logger.WithError(err).Fatal("could not read allowed_signers")
		}
		alreadyPresent := false
		for _, line := range strings.Split(strings.ReplaceAll(string(existingBytes), "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) == entry {
				alreadyPresent = true
				break
			}
		}
		if !alreadyPresent {
			var buf bytes.Buffer
			buf.Write(existingBytes)
			if len(existingBytes) > 0 && existingBytes[len(existingBytes)-1] != '\n' {
				buf.WriteByte('\n')
			}
			buf.WriteString(entry + "\n")
			if err := writeFileAtomic(allowedPath, buf.Bytes(), 0o600); err != nil {
				logger.WithError(err).Fatal("could not write allowed_signers")
			}
		}
	}

	// Create gpg.ssh.program wrapper on Unix so Git signs without needing global SSH_AUTH_SOCK.
	exePath, _ := os.Executable()
	sock := resolveAgentSocketForCLI(args, *socketFlag)
	wrapperPath := filepath.Join(enpassSSHDir, "ssh-sign.sh")
	if runtime.GOOS != "windows" && exePath != "" {
		script := fmt.Sprintf("#!/bin/sh\nexport ENPASS_SSH_AUTH_SOCK='%s'\nexec '%s' ssh-sign \"$@\"\n",
			shellQuote(sock), shellQuote(exePath))
		if err := writeFileAtomic(wrapperPath, []byte(script), 0o700); err != nil {
			logger.WithError(err).Fatal("could not write ssh-sign wrapper script")
		}
	}

	setGit := func(k, v string) {
		if out, err := exec.Command(gitBin, "config", scopeFlag, k, v).CombinedOutput(); err != nil {
			logger.Fatalf("git config %s %s failed: %v (%s)", k, v, err, strings.TrimSpace(string(out)))
		}
	}

	setGit("gpg.format", "ssh")
	setGit("commit.gpgsign", "true")
	setGit("user.signingkey", "key::"+pubLine)
	if runtime.GOOS != "windows" && exePath != "" {
		setGit("gpg.ssh.program", wrapperPath)
	}
	if userEmail != "" {
		setGit("gpg.ssh.allowedSignersFile", allowedPath)
	}

	fmt.Printf("Configured Git (%s) SSH commit signing with key %q (%s)\n", scopeFlag, chosen.ItemTitle, chosen.Fingerprint)
}

func xmlEscapeString(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func systemdEscapeArg(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(s)
	return `"` + s + `"`
}

func runSSHSetupCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdSSHSetup, flag.ExitOnError)
	uninstall := fs.Bool("uninstall", false, "Uninstall the OS autostart service.")
	socketFlag := fs.String("socket", "", "SSH agent socket path.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse ssh-setup flags")
	}

	exe, err := os.Executable()
	if err != nil {
		logger.WithError(err).Fatal("could not determine enpasscli binary path")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		logger.WithError(err).Fatal("could not determine home directory")
	}

	serviceArgs := []string{"ssh-agent"}
	if *socketFlag != "" {
		serviceArgs = append(serviceArgs, "-socket="+config.ExpandPath(*socketFlag))
	}
	if args.configPath != nil && *args.configPath != "" {
		serviceArgs = append(serviceArgs, "-config="+config.ExpandPath(*args.configPath))
	}

	managedCfg := filepath.Join(home, ".ssh", "enpass", "config")

	switch runtime.GOOS {
	case "darwin":
		plistPath := filepath.Join(home, "Library", "LaunchAgents", "com.enpass-cli.ssh-agent.plist")
		if *uninstall {
			_ = exec.Command("launchctl", "unload", plistPath).Run()
			_ = os.Remove(plistPath)
			_ = os.Remove(managedCfg)
			fmt.Printf("Removed macOS LaunchAgent %s and %s\n", plistPath, managedCfg)
			return
		}
		if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
			logger.WithError(err).Fatal("could not create LaunchAgents dir")
		}
		logPath := filepath.Join(home, "Library", "Caches", "enpass-cli", "ssh-agent.log")
		if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
			logger.WithError(err).Fatal("could not create ssh-agent log dir")
		}
		var progArgs strings.Builder
		fmt.Fprintf(&progArgs, "        <string>%s</string>\n", xmlEscapeString(exe))
		for _, a := range serviceArgs {
			fmt.Fprintf(&progArgs, "        <string>%s</string>\n", xmlEscapeString(a))
		}
		escapedLogPath := xmlEscapeString(logPath)
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.enpass-cli.ssh-agent</string>
    <key>ProgramArguments</key>
    <array>
%s    </array>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>30</integer>
    <key>StandardOutPath</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>%s</string>
</dict>
</plist>
`, progArgs.String(), escapedLogPath, escapedLogPath)
		if err := writeFileAtomic(plistPath, []byte(plist), 0o644); err != nil {
			logger.WithError(err).Fatal("could not write launchd plist")
		}
		fmt.Printf("Installed macOS LaunchAgent (Aqua session for Touch ID): %s\n", plistPath)
		fmt.Printf("LaunchAgent log: %s\n", logPath)
		if hasContainerVaultPath(args) {
			fmt.Printf("Note: macOS blocks launchd services from reading ~/Library/Containers unless %q has Full Disk Access (System Settings -> Privacy & Security -> Full Disk Access) or your vault is moved outside ~/Library/Containers/.\n", exe)
		}
		fmt.Printf("Start now with: launchctl load -w %q\n", plistPath)

	case "linux":
		unitPath := filepath.Join(home, ".config", "systemd", "user", "enpass-ssh-agent.service")
		if *uninstall {
			_ = exec.Command("systemctl", "--user", "disable", "--now", "enpass-ssh-agent.service").Run()
			_ = os.Remove(unitPath)
			_ = os.Remove(managedCfg)
			fmt.Printf("Removed systemd user unit %s and %s\n", unitPath, managedCfg)
			return
		}
		if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
			logger.WithError(err).Fatal("could not create systemd user dir")
		}
		execParts := make([]string, 0, 1+len(serviceArgs))
		execParts = append(execParts, systemdEscapeArg(exe))
		for _, a := range serviceArgs {
			execParts = append(execParts, systemdEscapeArg(a))
		}
		unit := fmt.Sprintf(`[Unit]
Description=enpass-cli SSH Agent

[Service]
ExecStart=%s
Restart=on-failure

[Install]
WantedBy=default.target
`, strings.Join(execParts, " "))
		if err := writeFileAtomic(unitPath, []byte(unit), 0o644); err != nil {
			logger.WithError(err).Fatal("could not write systemd user unit")
		}
		fmt.Printf("Installed systemd user service: %s\n", unitPath)
		fmt.Println("Enable and start with: systemctl --user daemon-reload && systemctl --user enable --now enpass-ssh-agent.service")

	case "windows":
		if *uninstall {
			_ = os.Remove(managedCfg)
			fmt.Printf("Removed %s (remove the EnpassSSHAgent scheduled task via: schtasks /Delete /TN \"EnpassSSHAgent\" /F)\n", managedCfg)
			return
		}
		fmt.Println("On Windows:")
		fmt.Println("  1. Stop & disable the built-in OpenSSH agent service (Administrator PowerShell):")
		fmt.Println("       Set-Service -Name ssh-agent -StartupType Disabled; Stop-Service ssh-agent")
		fmt.Printf("  2. Register logon task:\n       schtasks /Create /TN \"EnpassSSHAgent\" /TR \"\\\"%s\\\" %s\" /SC ONLOGON /F\n", exe, strings.Join(serviceArgs, " "))
	}

	if !*uninstall {
		sock := resolveAgentSocketForCLI(args, *socketFlag)
		if _, statErr := os.Stat(managedCfg); statErr == nil {
			if err := sshagent.EnsureSSHConfigInclude(""); err != nil {
				logger.WithError(err).Fatal("could not update ~/.ssh/config Include")
			}
			fmt.Printf("Preserved existing %s and ensured ~/.ssh/config Include (run 'enpasscli ssh-sync-config' to refresh)\n", managedCfg)
		} else {
			managedPath, _, err := sshagent.SyncSSHConfig(nil, nil, sock, "")
			if err != nil {
				logger.WithError(err).Fatal("could not configure ~/.ssh/enpass/config")
			}
			fmt.Printf("Updated SSH client config include via %s (run 'enpasscli ssh-sync-config' after adding keys/bookmarks)\n", managedPath)
		}
		fmt.Println("Enable shell integration (SSH_AUTH_SOCK, completions & helpers): enpasscli shell-init")
	}
}

func runSSHDoctorCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdSSHDoctor, flag.ExitOnError)
	socketFlag := fs.String("socket", "", "SSH agent socket path.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse ssh-doctor flags")
	}

	sock := resolveAgentSocketForCLI(args, *socketFlag)
	checks := collectSSHDoctorChecks(args, sock)

	fmt.Println("enpasscli ssh-doctor:")
	for _, c := range checks {
		mark := "[OK]"
		switch c.Status {
		case tui.DoctorWarn:
			mark = "[WARN]"
		case tui.DoctorFail:
			mark = "[FAIL]"
		}
		fmt.Printf("  %s %s\n", mark, c.Detail)
		if c.Hint != "" {
			fmt.Printf("  [WARN] %s\n", c.Hint)
		}
	}
}

func collectSSHDoctorChecks(args *Args, sock string) []tui.DoctorCheck {
	var checks []tui.DoctorCheck

	// 1. Config check
	if args != nil && args.cfgPath != "" {
		nVaults := 0
		if args.cfg != nil {
			nVaults = len(args.cfg.Vaults)
		}
		checks = append(checks, tui.DoctorCheck{
			Name:   "Config",
			Status: tui.DoctorOK,
			Detail: fmt.Sprintf("Config loaded: %s (%d vault(s))", args.cfgPath, nVaults),
		})
	} else {
		checks = append(checks, tui.DoctorCheck{
			Name:   "Config",
			Status: tui.DoctorWarn,
			Detail: "No config.toml/agent.toml found (run 'enpasscli init')",
		})
	}

	// 2. Socket check
	if runtime.GOOS != "windows" {
		info, err := os.Stat(sock)
		if err != nil {
			var hint string
			if runtime.GOOS == "darwin" {
				if home, herr := os.UserHomeDir(); herr == nil {
					logPath := filepath.Join(home, "Library", "Caches", "enpass-cli", "ssh-agent.log")
					lastLine := lastNonEmptyLogLine(logPath)
					if lastLine != "" {
						hint = fmt.Sprintf("LaunchAgent log (%s): %s", logPath, lastLine)
					}
					if strings.Contains(strings.ToLower(lastLine), "operation not permitted") || hasContainerVaultPath(args) {
						exePath, _ := os.Executable()
						if exePath == "" {
							exePath = "enpasscli"
						}
						tccHint := fmt.Sprintf("macOS TCC hint: grant Full Disk Access to %q in System Settings -> Privacy & Security -> Full Disk Access if launchd cannot read a vault under ~/Library/Containers/", exePath)
						if hint != "" {
							hint += " | " + tccHint
						} else {
							hint = tccHint
						}
					}
				}
			}
			checks = append(checks, tui.DoctorCheck{
				Name:   "Agent Socket",
				Status: tui.DoctorFail,
				Detail: fmt.Sprintf("SSH agent socket missing: %s (is 'enpasscli ssh-agent' running?)", sock),
				Hint:   hint,
			})
		} else {
			perm := info.Mode().Perm()
			if perm&0o077 != 0 {
				checks = append(checks, tui.DoctorCheck{
					Name:   "Socket Permissions",
					Status: tui.DoctorFail,
					Detail: fmt.Sprintf("Socket %s has overly permissive mode %04o (expected 0600)", sock, perm),
				})
			} else {
				checks = append(checks, tui.DoctorCheck{
					Name:   "Socket Permissions",
					Status: tui.DoctorOK,
					Detail: fmt.Sprintf("Socket exists with mode %04o: %s", perm, sock),
				})
			}
			if c, derr := net.DialTimeout("unix", sock, 300*time.Millisecond); derr == nil {
				_ = c.Close()
				checks = append(checks, tui.DoctorCheck{
					Name:   "Agent Connectivity",
					Status: tui.DoctorOK,
					Detail: "Agent socket is accepting connections",
				})
			} else {
				checks = append(checks, tui.DoctorCheck{
					Name:   "Agent Connectivity",
					Status: tui.DoctorFail,
					Detail: "Socket exists but is stale (not accepting connections)",
				})
			}
		}
	} else {
		checks = append(checks, tui.DoctorCheck{
			Name:   "Agent Socket",
			Status: tui.DoctorOK,
			Detail: fmt.Sprintf("Windows named pipe target: %s", sock),
		})
	}

	// 3. Control socket status
	if st, err := sshagent.SendControlCommand(sshagent.ControlSocketPath(sock), "status"); err == nil && st.OK {
		checks = append(checks, tui.DoctorCheck{
			Name:   "Control Endpoint",
			Status: tui.DoctorOK,
			Detail: fmt.Sprintf("Control endpoint healthy (locked=%v, keys=%d, approval=%s)", st.Locked, st.KeyCount, st.ApprovalMode),
		})
	} else {
		checks = append(checks, tui.DoctorCheck{
			Name:   "Control Endpoint",
			Status: tui.DoctorWarn,
			Detail: "Control endpoint unreachable",
		})
	}

	// 4. SSH_AUTH_SOCK & ~/.ssh/config check
	if envSock := os.Getenv("SSH_AUTH_SOCK"); envSock == sock {
		checks = append(checks, tui.DoctorCheck{
			Name:   "SSH_AUTH_SOCK",
			Status: tui.DoctorOK,
			Detail: "SSH_AUTH_SOCK points to enpasscli agent",
		})
	} else if envSock != "" {
		checks = append(checks, tui.DoctorCheck{
			Name:   "SSH_AUTH_SOCK",
			Status: tui.DoctorWarn,
			Detail: fmt.Sprintf("SSH_AUTH_SOCK=%q differs from %q (fine if using ~/.ssh/config IdentityAgent)", envSock, sock),
		})
	}
	if home, err := os.UserHomeDir(); err == nil {
		if b, err := os.ReadFile(filepath.Join(home, ".ssh", "config")); err == nil && strings.Contains(string(b), "enpass/config") {
			checks = append(checks, tui.DoctorCheck{
				Name:   "SSH Client Include",
				Status: tui.DoctorOK,
				Detail: "~/.ssh/config includes ~/.ssh/enpass/config",
			})
		} else {
			checks = append(checks, tui.DoctorCheck{
				Name:   "SSH Client Include",
				Status: tui.DoctorWarn,
				Detail: "~/.ssh/config does not include ~/.ssh/enpass/config (run 'enpasscli ssh-sync-config')",
			})
		}
	}

	// 5. Git signing check
	if gitBin, err := exec.LookPath("git"); err == nil {
		out, _ := exec.Command(gitBin, "config", "--get", "gpg.format").Output()
		if strings.TrimSpace(string(out)) == "ssh" {
			checks = append(checks, tui.DoctorCheck{
				Name:   "Git Commit Signing",
				Status: tui.DoctorOK,
				Detail: "Git SSH commit signing is enabled (gpg.format=ssh)",
			})
		} else {
			checks = append(checks, tui.DoctorCheck{
				Name:   "Git Commit Signing",
				Status: tui.DoctorWarn,
				Detail: "Git SSH commit signing not enabled (run 'enpasscli ssh-git-setup')",
			})
		}
	}

	return checks
}

func syncSSHConfigFromStatus(resp sshagent.ControlResponse, rules []sshagent.KeyRuleConfig, sock, sshDir string) (string, int, error) {
	loaded := make([]sshagent.LoadedKey, 0, len(resp.Keys))
	for _, k := range resp.Keys {
		if strings.TrimSpace(k.PublicKey) == "" {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
		if err != nil {
			continue
		}
		var bms []sshagent.SSHBookmark
		for _, bm := range k.Bookmarks {
			bms = append(bms, sshagent.SSHBookmark{
				Aliases:  append([]string(nil), bm.Aliases...),
				HostName: bm.HostName,
				User:     bm.User,
				Port:     bm.Port,
			})
		}
		loaded = append(loaded, sshagent.LoadedKey{
			PublicKeyInfo: sshagent.PublicKeyInfo{
				VaultName:   k.Vault,
				ItemUUID:    k.ItemUUID,
				ItemTitle:   k.Title,
				KeyType:     k.KeyType,
				Fingerprint: k.Fingerprint,
				Comment:     k.Comment,
				Category:    k.Category,
				Tags:        append([]string(nil), k.Tags...),
				PublicKey:   pub,
				Bookmarks:   bms,
			},
		})
	}
	if len(resp.Keys) > 0 && len(loaded) == 0 {
		return "", 0, errors.New("running ssh-agent predates live sync; restart ssh-agent or run 'enpasscli ssh-sync-config'")
	}
	return sshagent.SyncSSHConfig(loaded, rules, sock, sshDir)
}

func runSSHUICommand(logger *logrus.Logger, args *Args) {
	if *args.nonInteractive {
		logger.Fatal("ssh-ui cannot run in -nonInteractive mode")
	}

	fs := flag.NewFlagSet(cmdSSHUI, flag.ExitOnError)
	socketFlag := fs.String("socket", "", "SSH agent socket path.")
	sshDirFlag := fs.String("ssh-dir", "", "Target ~/.ssh directory (defaults to ~/.ssh).")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse ssh-ui flags")
	}

	sock := resolveAgentSocketForCLI(args, *socketFlag)
	ctl := sshagent.ControlSocketPath(sock)
	sshDir := config.ExpandPath(*sshDirFlag)
	if sshDir == "" {
		if home, herr := os.UserHomeDir(); herr == nil {
			sshDir = filepath.Join(home, ".ssh")
		}
	}
	rules := extractSSHKeyRules(args.cfg)

	prevLogOut := logger.Out
	if prevLogOut == nil {
		prevLogOut = os.Stderr
	}
	logger.SetOutput(io.Discard)

	err := tui.RunSSHUI(tui.SSHUIOptions{
		SocketPath:   sock,
		ControlPath:  ctl,
		SSHDir:       sshDir,
		ConfigRules:  rules,
		PollInterval: 2 * time.Second,
		FetchStatus: func() (sshagent.ControlResponse, error) {
			return sshagent.SendControlCommand(ctl, "status")
		},
		SendAction: func(req sshagent.ControlRequest) (sshagent.ControlResponse, error) {
			return sshagent.SendControlRequest(ctl, req)
		},
		RunDoctor: func() []tui.DoctorCheck {
			return collectSSHDoctorChecks(args, sock)
		},
		ReadSSHConfig: func() (string, error) {
			if sshDir == "" {
				return "", os.ErrNotExist
			}
			b, rerr := os.ReadFile(filepath.Join(sshDir, "enpass", "config"))
			if rerr != nil {
				return "", rerr
			}
			return string(b), nil
		},
		ReadGitSignKey: func() string {
			gitBin, gerr := exec.LookPath("git")
			if gerr != nil {
				return ""
			}
			out, _ := exec.Command(gitBin, "config", "--get", "user.signingkey").Output()
			return strings.TrimSpace(string(out))
		},
		SyncConfig: func(resp sshagent.ControlResponse) (string, int, error) {
			return syncSSHConfigFromStatus(resp, rules, sock, sshDir)
		},
	})

	logger.SetOutput(prevLogOut)
	if err != nil {
		logger.WithError(err).Fatal("ssh-ui exited with error")
	}
}

func hasContainerVaultPath(args *Args) bool {
	if args == nil {
		return false
	}
	if args.vaultPath != nil && strings.Contains(*args.vaultPath, "/Library/Containers/") {
		return true
	}
	if args.cfg != nil {
		for _, v := range args.cfg.Vaults {
			if strings.Contains(v.Path, "/Library/Containers/") {
				return true
			}
		}
	}
	return false
}

func lastNonEmptyLogLine(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if trimmed := strings.TrimSpace(lines[i]); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
