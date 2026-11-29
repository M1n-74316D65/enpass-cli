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
	if err := fs.Parse(args.filters); err != nil {
		logger.WithError(err).Fatal("could not parse init flags")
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
		vaults = append(vaults, config.VaultConfig{
			Name:    name,
			Path:    p,
			Keyfile: *args.keyFilePath,
		})
	} else if len(discovered) > 0 {
		fmt.Printf("Discovered %d Enpass vault(s):\n", len(discovered))
		for i, dv := range discovered {
			kf := ""
			if dv.HasKeyfile {
				kf = " [keyfile]"
			}
			fmt.Printf("  [%d] %s (%d items)%s — %s\n", i+1, dv.Name, dv.ItemsCount, kf, dv.Path)
			vaults = append(vaults, config.VaultConfig{
				Name: dv.Name,
				Path: dv.Path,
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
		vaults = append(vaults, config.VaultConfig{Name: name, Path: p})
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

	if err := config.Save(*outPath, cfg); err != nil {
		logger.WithError(err).Fatal("could not save config.toml")
	}

	fmt.Printf("Saved configuration to %s\n", *outPath)
	fmt.Println("Next steps:")
	fmt.Println("  enpass-cli list                     # zero-flag vault listing")
	fmt.Println("  enpass-cli ui                       # interactive 2-pane TUI")
	fmt.Println("  enpass-cli ssh-setup                # install SSH agent service & ~/.ssh/config")
	fmt.Println("  enpass-cli completion zsh           # shell tab completions")
}
