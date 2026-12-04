package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/hazcod/enpass-cli/pkg/config"
	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/sirupsen/logrus"
)

func runInitCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdInit, flag.ExitOnError)
	outPath := fs.String("out", config.DefaultConfigPath(), "Output path for config.toml.")
	vaultFlag := fs.String("vault", *args.vaultPath, "Vault directory path (skips auto-discovery prompt if provided).")
	unlockFlag := fs.String("unlock", "", "Default unlock mode: biometric, keyring, pin, or prompt.")
	clearFlag := fs.String("clear", "45s", "Clipboard auto-clear duration (e.g. 45s, 0 to disable).")
	forceFlag := fs.Bool("f", false, "Overwrite existing config.toml without prompting.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse init flags")
	}

	destPath := config.ExpandPath(*outPath)
	if !*forceFlag {
		if _, statErr := os.Stat(destPath); statErr == nil {
			if *args.nonInteractive || !confirm(logger, args, fmt.Sprintf("Overwrite existing %s?", destPath)) {
				logger.Fatal("config file already exists (pass -f or confirm to overwrite)")
			}
		}
	}

	reader := bufio.NewReader(os.Stdin)
	askLine := func(promptStr, def string) string {
		if *args.nonInteractive {
			return def
		}
		if def != "" {
			fmt.Printf("%s [%s]: ", promptStr, def)
		} else {
			fmt.Printf("%s: ", promptStr)
		}
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}

	discovered := config.DiscoverVaults()
	var vaults []config.VaultConfig
	defaultVaultName := ""

	if *vaultFlag != "" {
		p := config.ExpandPath(*vaultFlag)
		v, err := enpass.NewVault(p, logger.Level)
		if err != nil {
			logger.WithError(err).Fatalf("could not load vault at %q", p)
		}
		name := v.VaultInfo().VaultName
		if name == "" {
			name = filepath.Base(p)
		}
		defaultVaultName = name
		kfPath := *args.keyFilePath
		if kfPath == "" && v.VaultInfo().HasKeyfile == 1 {
			kfPath = config.ExpandPath(askLine("Keyfile path for "+name, ""))
		}
		vaults = append(vaults, config.VaultConfig{
			Name:    name,
			Path:    p,
			Keyfile: kfPath,
		})
	} else if len(discovered) > 0 {
		fmt.Printf("Discovered %d Enpass vault(s):\n", len(discovered))
		for i, dv := range discovered {
			kf := ""
			if dv.HasKeyfile {
				kf = " [keyfile]"
			}
			fmt.Printf("  [%d] %s (%d items)%s — %s\n", i+1, dv.Name, dv.ItemsCount, kf, dv.Path)
			kfPath := ""
			if dv.HasKeyfile {
				kfPath = config.ExpandPath(askLine("Keyfile path for "+dv.Name+" (optional)", ""))
			}
			vaults = append(vaults, config.VaultConfig{
				Name:    dv.Name,
				Path:    dv.Path,
				Keyfile: kfPath,
			})
		}
		choiceStr := askLine(fmt.Sprintf("Default vault [1-%d]", len(discovered)), "1")
		idx, err := strconv.Atoi(choiceStr)
		if err != nil || idx < 1 || idx > len(discovered) {
			idx = 1
		}
		defaultVaultName = vaults[idx-1].Name
	} else {
		manualPath := askLine("Path to your Enpass vault directory (containing vault.enpassdb)", "")
		if manualPath == "" {
			logger.Fatal("no vault path provided")
		}
		p := config.ExpandPath(manualPath)
		v, err := enpass.NewVault(p, logger.Level)
		if err != nil {
			logger.WithError(err).Fatalf("invalid Enpass vault at %q", p)
		}
		name := v.VaultInfo().VaultName
		if name == "" {
			name = filepath.Base(p)
		}
		defaultVaultName = name
		kfPath := ""
		if v.VaultInfo().HasKeyfile == 1 {
			kfPath = config.ExpandPath(askLine("Keyfile path for "+name, ""))
		}
		vaults = append(vaults, config.VaultConfig{Name: name, Path: p, Keyfile: kfPath})
	}

	defaultUnlock := *unlockFlag
	if defaultUnlock == "" {
		switch runtime.GOOS {
		case "darwin":
			defaultUnlock = "biometric"
		case "windows":
			defaultUnlock = "keyring"
		default:
			defaultUnlock = "prompt"
		}
		defaultUnlock = askLine("Default unlock mode (biometric/keyring/pin/prompt)", defaultUnlock)
	}
	defaultUnlock = strings.ToLower(strings.TrimSpace(defaultUnlock))
	switch defaultUnlock {
	case "biometric", "keyring", "pin", "prompt":
	default:
		logger.Fatalf("invalid unlock mode %q (expected biometric, keyring, pin, or prompt)", defaultUnlock)
	}
	for i := range vaults {
		vaults[i].Unlock = defaultUnlock
	}

	clearDur := askLine("Clipboard auto-clear duration (e.g. 45s, 0 to disable)", *clearFlag)

	cachePub := true
	cfg := &config.Config{
		DefaultVault:   defaultVaultName,
		Sort:           true,
		ClipboardClear: clearDur,
		Output:         "table",
		Vaults:         vaults,
		SSHAgent: config.SSHAgentConfig{
			AutoLock:        "4h",
			Approval:        "per-app",
			ApprovalTTL:     "until-lock",
			CachePublicKeys: &cachePub,
		},
	}
	if _, err := cfg.ClipboardClearDuration(); err != nil {
		logger.WithError(err).Fatal("invalid clipboard auto-clear duration")
	}

	if err := config.Save(destPath, cfg); err != nil {
		logger.WithError(err).Fatal("could not save config.toml")
	}

	binName := "enpasscli"
	if len(os.Args) > 0 && strings.TrimSpace(os.Args[0]) != "" {
		if base := filepath.Base(os.Args[0]); base != "" && base != "." && base != string(filepath.Separator) {
			binName = base
		}
	}

	fmt.Printf("Saved configuration to %s\n", destPath)
	fmt.Println("Next steps:")
	fmt.Printf("  %s list                     # zero-flag vault listing\n", binName)
	fmt.Printf("  %s ui                       # interactive 2-pane TUI\n", binName)
	fmt.Printf("  %s ssh-setup                # install SSH agent service & ~/.ssh/config\n", binName)
	fmt.Printf("  %s completion zsh           # shell tab completions\n", binName)
}
