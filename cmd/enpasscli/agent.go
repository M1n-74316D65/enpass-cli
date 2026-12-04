package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hazcod/enpass-cli/pkg/config"
	"github.com/hazcod/enpass-cli/pkg/daemon"
	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/hazcod/enpass-cli/pkg/sshagent"
	"github.com/hazcod/enpass-cli/pkg/unlock"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

type vaultSource struct {
	name        string
	path        string
	keyfile     string
	unlockMode  string
	credentials *enpass.VaultCredentials
	store       credentialStore
	lastModTime time.Time
}

// runSSHAgentCommand handles `enpass-cli ssh-agent`. It supports both single-vault
// CLI invocation (-vault=...) and multi-vault config.toml / agent.toml configuration.
func runSSHAgentCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdSSHAgent, flag.ExitOnError)
	socketFlag := fs.String("socket", "", "Unix socket path (ignored on Windows).")
	configFlag := fs.String("agent-config", "", "Path to config.toml or legacy agent.toml configuration file.")
	autoLockFlag := fs.String("auto-lock", "", "Idle auto-lock duration (e.g. 4h, 30m, 0 to disable).")
	approvalFlag := fs.String("approval", "", "Approval mode: per-app, per-request, once, or never.")
	tagFlag := fs.String("tag", "", "Only serve SSH keys with this Enpass tag.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse ssh-agent flags")
	}

	var cfg *sshagent.Config
	configPath := *configFlag
	if configPath == "" && args.configPath != nil && *args.configPath != "" {
		configPath = *args.configPath
	}
	if configPath == "" && *args.vaultPath == "" {
		if args.cfgPath != "" {
			configPath = args.cfgPath
		} else if defaultCfg := sshagent.DefaultConfigPath(); defaultCfg != "" {
			if _, err := os.Stat(defaultCfg); err == nil {
				configPath = defaultCfg
			}
		}
	}
	if configPath != "" {
		var err error
		cfg, err = sshagent.LoadConfig(configPath)
		if err != nil {
			logger.WithError(err).Fatal("could not load agent config")
		}
	}

	if cfg == nil && *args.vaultPath == "" {
		logger.Fatal("ssh-agent requires -vault=PATH or a config.toml / agent.toml config (-agent-config=PATH)")
	}

	// Resolve effective options (CLI flags override agent.toml).
	socketPath := *socketFlag
	if socketPath == "" && cfg != nil {
		socketPath = cfg.Socket
	}
	if socketPath == "" {
		socketPath = sshagent.DefaultSocketPath()
	}

	autoLock := 4 * time.Hour
	if cfg != nil {
		var err error
		autoLock, err = cfg.AutoLockDuration()
		if err != nil {
			logger.WithError(err).Fatal("invalid auto_lock in agent.toml")
		}
	}
	if *autoLockFlag != "" {
		if *autoLockFlag == "0" || strings.EqualFold(*autoLockFlag, "never") {
			autoLock = 0
		} else {
			d, err := time.ParseDuration(*autoLockFlag)
			if err != nil {
				logger.WithError(err).Fatalf("invalid -auto-lock duration %q", *autoLockFlag)
			}
			autoLock = d
		}
	}

	approvalMode := sshagent.ApprovalPerApp
	if cfg != nil {
		var err error
		approvalMode, err = cfg.ApprovalMode()
		if err != nil {
			logger.WithError(err).Fatal("invalid approval in agent.toml")
		}
	}
	if *approvalFlag != "" {
		var err error
		approvalMode, err = sshagent.ParseApprovalMode(*approvalFlag)
		if err != nil {
			logger.WithError(err).Fatal("invalid -approval mode")
		}
	}

	var approvalTTL time.Duration
	cachePub := true
	if cfg != nil {
		var err error
		approvalTTL, err = cfg.ApprovalTTLDuration()
		if err != nil {
			logger.WithError(err).Fatal("invalid approval_ttl in agent.toml")
		}
		cachePub = cfg.ShouldCachePublicKeys()
	}

	// Assemble vault sources.
	var sources []*vaultSource
	if cfg != nil && len(cfg.Vaults) > 0 {
		for _, vc := range cfg.Vaults {
			src := &vaultSource{
				name:       vc.Name,
				path:       vc.Path,
				keyfile:    vc.Keyfile,
				unlockMode: strings.ToLower(strings.TrimSpace(vc.Unlock)),
			}
			sources = append(sources, src)
		}
	} else {
		unlockMode := "prompt"
		if *args.biometricEnable {
			unlockMode = "biometric"
		} else if *args.keyringEnable {
			unlockMode = "keyring"
		} else if *args.pinEnable {
			unlockMode = "pin"
		}
		vaultTarget := *args.vaultPath
		vaultName := filepath.Base(vaultTarget)
		if args.cfg != nil {
			if vc, rerr := args.cfg.ResolveVault(vaultTarget); rerr == nil {
				vaultTarget = vc.Path
				vaultName = vc.Name
			} else {
				vaultTarget = config.ExpandPath(vaultTarget)
				vaultName = filepath.Base(vaultTarget)
			}
		} else {
			vaultTarget = config.ExpandPath(vaultTarget)
			vaultName = filepath.Base(vaultTarget)
		}
		sources = append(sources, &vaultSource{
			name:       vaultName,
			path:       vaultTarget,
			keyfile:    *args.keyFilePath,
			unlockMode: unlockMode,
		})
	}

	// Build rule list (CLI -tag or agent.toml [[ssh-keys]]).
	var rules []sshagent.KeyRuleConfig
	if cfg != nil {
		rules = cfg.SSHKeys
	}
	var cliTags []string
	if strings.TrimSpace(*tagFlag) != "" {
		cliTags = []string{strings.TrimSpace(*tagFlag)}
	}

	var srcMu sync.Mutex
	unlockAll := func() ([]sshagent.LoadedKey, error) {
		srcMu.Lock()
		defer srcMu.Unlock()

		var allKeys []sshagent.LoadedKey
		for _, src := range sources {
			keys, err := openAndLoadVault(logger, args, src, cliTags, true)
			if err != nil {
				return nil, fmt.Errorf("vault %q: %w", src.name, err)
			}
			allKeys = append(allKeys, keys...)
		}
		return sshagent.ApplyKeyRules(allKeys, rules), nil
	}

	reloadIfChanged := func() ([]sshagent.LoadedKey, bool, error) {
		srcMu.Lock()
		defer srcMu.Unlock()

		changed := false
		for _, src := range sources {
			v, err := enpass.NewVault(src.path, logger.Level)
			if err != nil {
				continue
			}
			if mt, err := v.ModTime(); err == nil && mt.After(src.lastModTime) {
				changed = true
				break
			}
		}
		if !changed {
			return nil, false, nil
		}

		var allKeys []sshagent.LoadedKey
		for _, src := range sources {
			keys, err := openAndLoadVault(logger, args, src, cliTags, false)
			if err != nil {
				return nil, false, err
			}
			allKeys = append(allKeys, keys...)
		}
		return sshagent.ApplyKeyRules(allKeys, rules), true, nil
	}

	wipeSourceKeys := func() {
		srcMu.Lock()
		defer srcMu.Unlock()
		for _, src := range sources {
			if src.credentials != nil {
				clear(src.credentials.DBKey)
				src.credentials.DBKey = nil
				src.credentials.Password = ""
			}
		}
	}

	initialKeys, err := unlockAll()
	if err != nil {
		logger.WithError(err).Fatal("could not unlock vault(s) for ssh-agent")
	}

	initialCount := len(initialKeys)
	backend := sshagent.NewEnpassAgent(initialKeys, sshagent.AgentOptions{
		ApprovalMode:    approvalMode,
		ApprovalTTL:     approvalTTL,
		AutoLock:        autoLock,
		CachePublicKeys: cachePub,
		ReloadFunc:      reloadIfChanged,
		UnlockFunc:      unlockAll,
		OnListening: func() {
			logger.WithFields(logrus.Fields{
				"keys":      initialCount,
				"socket":    socketPath,
				"approval":  approvalMode,
				"auto_lock": autoLock,
			}).Info("enpass-cli ssh-agent listening")
			if runtime.GOOS != "windows" {
				fmt.Printf("export SSH_AUTH_SOCK=%q\n", socketPath)
			}
		},
	})
	backend.SetOnLock(wipeSourceKeys)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := sshagent.ListenAndServe(ctx, backend, socketPath, logger); err != nil {
		logger.WithError(err).Fatal("ssh-agent failed")
	}
}

func openAndLoadVault(logger *logrus.Logger, args *Args, src *vaultSource, tags []string, allowPrompt bool) ([]sshagent.LoadedKey, error) {
	v, err := enpass.NewVault(src.path, logger.Level)
	if err != nil {
		return nil, err
	}

	if src.credentials == nil || !src.credentials.IsComplete() {
		// Check session daemon first for instant unlock.
		if key, ok := daemon.NewClient("").GetDBKey(src.path); ok && len(key) > 0 {
			src.credentials = &enpass.VaultCredentials{
				DBKey:       key,
				KeyfilePath: src.keyfile,
			}
		}
	}

	if src.credentials == nil || !src.credentials.IsComplete() {
		if !allowPrompt {
			return nil, errors.New("vault is locked")
		}
		if src.store == nil {
			switch src.unlockMode {
			case "biometric":
				tmpArgs := *args
				p := src.path
				tmpArgs.vaultPath = &p
				bs, berr := initializeBiometricStoreErr(logger, &tmpArgs)
				if berr != nil {
					return nil, berr
				}
				src.store = bs
			case "keyring":
				vp, _ := filepath.EvalSymlinks(src.path)
				if vp == "" {
					vp = src.path
				}
				if ks, kerr := unlock.NewKeyringStore(vp, logger.Level); kerr == nil {
					src.store = ks
				} else {
					logger.WithError(kerr).Warn("could not initialize keyring store; falling back to password prompt")
				}
			case "pin":
				tmpArgs := *args
				p := src.path
				tmpArgs.vaultPath = &p
				ss, serr := initializeStoreErr(logger, &tmpArgs)
				if serr != nil {
					return nil, serr
				}
				src.store = ss
			}
		}
		tmpArgs := *args
		kf := src.keyfile
		tmpArgs.keyFilePath = &kf
		creds, cerr := assembleVaultCredentialsErr(logger, &tmpArgs, src.store)
		if cerr != nil {
			return nil, cerr
		}
		src.credentials = creds
	}

	if err := v.OpenReadOnly(src.credentials); err != nil {
		if src.credentials != nil {
			clear(src.credentials.DBKey)
			src.credentials.DBKey = nil
			src.credentials.Password = ""
			src.credentials = nil
		}
		return nil, err
	}
	defer v.Close()

	if src.store != nil {
		if err := src.store.Write(src.credentials.DBKey); err != nil {
			logger.WithError(err).Warn("could not persist unlock credentials to store")
		}
	}

	if mt, err := v.ModTime(); err == nil {
		src.lastModTime = mt
	}

	return sshagent.LoadKeysFromVault(v, sshagent.LoadOptions{
		VaultName: src.name,
		Tags:      tags,
	})
}

func runSSHImportCommand(logger *logrus.Logger, vault *enpass.Vault, args *Args) {
	fs := flag.NewFlagSet(cmdSSHImport, flag.ExitOnError)
	title := fs.String("title", "", "Enpass entry title (required).")
	filePath := fs.String("file", "", "Path to existing SSH private key file (required).")
	urlVal := fs.String("url", "", "Optional ssh://user@host[:port] URL for SSH config bookmarking.")
	tag := fs.String("tag", "ssh", "Enpass tag to assign to the entry.")
	notes := fs.String("notes", "", "Optional notes.")
	storePass := fs.Bool("keep-passphrase", true, "Store the key passphrase in the entry if the key is encrypted.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse ssh-import flags")
	}

	if *title == "" {
		*title = promptText(logger, args, "SSH key title")
	}
	if *title == "" {
		logger.Fatal("-title is required")
	}
	if *filePath == "" {
		logger.Fatal("-file is required")
	}

	pemBytes, err := os.ReadFile(sshagent.ExpandPath(*filePath))
	if err != nil {
		logger.WithError(err).Fatal("could not read private key file")
	}
	defer clear(pemBytes)

	var passphrase string
	signer, err := sshagent.ParsePrivateKey(pemBytes, nil)
	if err != nil {
		var missingErr *ssh.PassphraseMissingError
		if errors.As(err, &missingErr) {
			passphrase = prompt(logger, args, "SSH key passphrase")
			passBytes := []byte(passphrase)
			signer, err = sshagent.ParsePrivateKey(pemBytes, passBytes)
			clear(passBytes)
		}
		if err != nil {
			logger.WithError(err).Fatal("could not parse SSH private key")
		}
	}

	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " " + *title
	fp := ssh.FingerprintSHA256(signer.PublicKey())

	savedPass := ""
	if *storePass {
		savedPass = passphrase
	}

	entryUUID, err := vault.CreateSSHKeyEntry(&enpass.SSHKeyEntryData{
		Title:         *title,
		PrivateKeyPEM: string(pemBytes),
		PublicKey:     pubLine,
		Fingerprint:   fp,
		Passphrase:    savedPass,
		URL:           *urlVal,
		Tag:           *tag,
		Notes:         *notes,
	})
	if err != nil {
		logger.WithError(err).Fatal("could not save SSH key to vault")
	}

	logger.Printf("Imported SSH key %q (UUID: %s, Fingerprint: %s)", *title, entryUUID, fp)
	fmt.Println(pubLine)
}

func runSSHKeygenCommand(logger *logrus.Logger, vault *enpass.Vault, args *Args) {
	fs := flag.NewFlagSet(cmdSSHKeygen, flag.ExitOnError)
	title := fs.String("title", "", "Enpass entry title (required).")
	algo := fs.String("algo", "ed25519", "Key algorithm: ed25519, ecdsa, rsa4096, or rsa2048.")
	urlVal := fs.String("url", "", "Optional ssh://user@host[:port] URL for SSH config bookmarking.")
	tag := fs.String("tag", "ssh", "Enpass tag to assign to the entry.")
	notes := fs.String("notes", "", "Optional notes.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse ssh-keygen flags")
	}

	if *title == "" {
		*title = promptText(logger, args, "SSH key title")
	}
	if *title == "" {
		logger.Fatal("-title is required")
	}

	privPEM, pubLine, fp, err := sshagent.GenerateSSHKey(*algo, *title)
	if err != nil {
		logger.WithError(err).Fatal("could not generate SSH key")
	}

	entryUUID, err := vault.CreateSSHKeyEntry(&enpass.SSHKeyEntryData{
		Title:         *title,
		PrivateKeyPEM: privPEM,
		PublicKey:     pubLine,
		Fingerprint:   fp,
		URL:           *urlVal,
		Tag:           *tag,
		Notes:         *notes,
	})
	if err != nil {
		logger.WithError(err).Fatal("could not save generated SSH key to vault")
	}

	logger.Printf("Generated %s SSH key %q (UUID: %s, Fingerprint: %s)", *algo, *title, entryUUID, fp)
	fmt.Println(pubLine)
}

func runSSHPubCommand(logger *logrus.Logger, vault *enpass.Vault, args *Args) {
	fs := flag.NewFlagSet(cmdSSHPub, flag.ExitOnError)
	tag := fs.String("tag", "", "Filter keys by Enpass tag.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse ssh-pub flags")
	}

	var opts sshagent.LoadOptions
	if *tag != "" {
		opts.Tags = []string{*tag}
	}
	if fs.NArg() > 0 {
		opts.Items = fs.Args()
	}

	keys, err := sshagent.LoadKeysFromVault(vault, opts)
	if err != nil {
		logger.WithError(err).Fatal("could not load SSH keys from vault")
	}
	if len(keys) == 0 {
		logger.Fatal("no matching SSH keys found in vault")
	}
	for _, k := range keys {
		pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey)))
		if k.Comment != "" {
			fmt.Printf("%s %s\n", pub, k.Comment)
		} else {
			fmt.Println(pub)
		}
	}
}

// runSSHSignCommand is a gpg.ssh.program wrapper (analogous to 1Password's op-ssh-sign)
// that points SSH_AUTH_SOCK at enpass-cli's agent socket and runs ssh-keygen.
func runSSHSignCommand(logger *logrus.Logger, args *Args) {
	socketPath := resolveAgentSocketForCLI(args, "")

	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		logger.WithError(err).Fatal("ssh-keygen not found in PATH")
	}

	cmd := exec.Command(sshKeygen, args.filters...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if runtime.GOOS != "windows" {
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+socketPath)
	}
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitExitCode(exitErr))
		}
		logger.WithError(err).Fatal("ssh-keygen failed")
	}
}
