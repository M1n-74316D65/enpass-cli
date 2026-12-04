package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hazcod/enpass-cli/pkg/clipboard"
	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/sirupsen/logrus"
)

func runClearClipboardCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdClearClipboard, flag.ExitOnError)
	delay := fs.Duration("delay", 45*time.Second, "Delay before clearing clipboard.")
	hash := fs.String("hash", "", "Expected SHA-256 hex digest of clipboard text.")
	primary := fs.Bool("primary", false, "Use primary X11/Wayland selection.")
	if err := fs.Parse(args.filters); err != nil {
		return
	}
	if *delay <= 0 {
		return
	}
	var saltHex, macHex string
	if *hash == "" {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			return
		}
		parts := strings.SplitN(strings.TrimSpace(line), ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return
		}
		saltHex, macHex = parts[0], parts[1]
	}
	clipboard.Primary = *primary
	time.Sleep(*delay)
	if *hash != "" {
		_, _ = clipboard.ClearIfMatches(*hash)
	} else {
		_, _ = clipboard.ClearIfMatchesSalted(saltHex, macHex)
	}
	_ = logger
}

func resolveClipboardClearDuration(logger *logrus.Logger, args *Args) time.Duration {
	if args.clearAfter != nil && *args.clearAfter != "" {
		s := strings.TrimSpace(strings.ToLower(*args.clearAfter))
		if s == "0" || s == "never" || s == "none" || s == "false" {
			return 0
		}
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			logger.Fatalf("invalid -clear duration %q", *args.clearAfter)
		}
		return d
	}
	if args.cfg != nil {
		if d, err := args.cfg.ClipboardClearDuration(); err == nil {
			return d
		}
	}
	return 45 * time.Second
}

func copySecretWithAutoClear(logger *logrus.Logger, args *Args, secret string, sensitive bool) {
	if *args.clipboardPrimary {
		clipboard.Primary = true
		logger.Debug("primary selection enabled")
	}
	var err error
	if sensitive {
		err = clipboard.WriteSensitive(secret)
	} else {
		err = clipboard.WriteAll(secret)
	}
	if err != nil {
		logger.WithError(err).Fatal("could not copy value to clipboard")
	}
	clearAfter := resolveClipboardClearDuration(logger, args)
	if sensitive && clearAfter > 0 {
		if err := clipboard.ScheduleClear(secret, clearAfter); err != nil {
			logger.WithError(err).Debug("could not schedule clipboard auto-clear")
		} else {
			logger.Infof("copied to clipboard (auto-clearing in %s)", clearAfter)
		}
	}
}

func runTOTPCommand(logger *logrus.Logger, vault *enpass.Vault, args *Args) {
	fs := flag.NewFlagSet(cmdTOTP, flag.ExitOnError)
	copyFlag := fs.Bool("copy", false, "Copy TOTP code to clipboard instead of printing.")
	watchFlag := fs.Bool("watch", false, "Live-refresh TOTP code with countdown bar until Ctrl+C.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse totp flags")
	}
	filters := fs.Args()
	if len(filters) == 0 {
		logger.Fatal("totp command requires an entry filter")
	}

	entry, err := pickUniqueEntry(vault, "", filters, args)
	if err != nil {
		logger.WithError(err).Fatal("could not retrieve unique entry")
	}

	fields, err := vault.GetAllFields("totp", nil)
	if err != nil {
		logger.WithError(err).Fatal("could not query TOTP fields")
	}

	var secret string
	for _, f := range fields {
		if f.UUID == entry.UUID && !f.IsDeleted() {
			val, derr := f.Decrypt()
			if derr == nil && strings.TrimSpace(val) != "" {
				secret = val
				break
			}
		}
	}
	if secret == "" {
		logger.Fatalf("no TOTP field found for %q", entry.Title)
	}

	if *watchFlag {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigCh)

		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()

		render := func(now time.Time) {
			code, period, rem, err := enpass.ComputeTOTPWithPeriod(secret, now)
			if err != nil {
				logger.WithError(err).Fatal("could not compute TOTP code")
			}
			filled := rem * 10 / period
			if filled < 0 {
				filled = 0
			} else if filled > 10 {
				filled = 10
			}
			bar := strings.Repeat("#", filled) + strings.Repeat("-", 10-filled)
			fmt.Printf("\r%s  %s  [%s] %2ds ", entry.Title, code, bar, rem)
		}
		render(time.Now())
		for {
			select {
			case <-sigCh:
				fmt.Println()
				return
			case now := <-ticker.C:
				render(now)
			}
		}
	}

	code, err := enpass.ComputeTOTP(secret, time.Now())
	if err != nil {
		logger.WithError(err).Fatal("could not compute TOTP code")
	}

	if *copyFlag {
		copySecretWithAutoClear(logger, args, code, true)
		return
	}
	fmt.Println(code)
}

func copyEntryUpgraded(logger *logrus.Logger, vault *enpass.Vault, args *Args) {
	if *args.field != "" || *args.copyChain {
		entry, err := pickUniqueEntry(vault, "", args.filters, args)
		if err != nil {
			logger.WithError(err).Fatal("could not retrieve unique card")
		}
		fields, err := vault.GetAllFields("", nil)
		if err != nil {
			logger.WithError(err).Fatal("could not retrieve entry fields")
		}

		var itemFields []enpass.Card
		for _, f := range fields {
			if f.UUID == entry.UUID && !f.IsDeleted() {
				itemFields = append(itemFields, f)
			}
		}

		if *args.copyChain {
			// Step 1: Copy password
			passVal := ""
			totpSecret := ""
			for _, f := range itemFields {
				val, derr := f.Decrypt()
				if derr != nil || val == "" {
					continue
				}
				if f.Type == "password" && passVal == "" {
					passVal = val
				}
				if f.Type == "totp" && totpSecret == "" {
					totpSecret = val
				}
			}
			if passVal == "" {
				logger.Fatalf("no password field found for %q", entry.Title)
			}
			copySecretWithAutoClear(logger, args, passVal, true)
			if totpSecret == "" {
				return
			}
			if *args.nonInteractive {
				logger.Fatal("-chain cannot wait for Enter in -nonInteractive mode")
			}
			fmt.Fprintf(os.Stderr, "Password copied for %q. Press Enter to copy TOTP code... ", entry.Title)
			if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
				logger.WithError(err).Fatal("aborted before copying TOTP code")
			}
			code, err := enpass.ComputeTOTP(totpSecret, time.Now())
			if err != nil {
				logger.WithError(err).Fatal("could not compute TOTP code")
			}
			copySecretWithAutoClear(logger, args, code, true)
			return
		}

		// Copy specific field (-field=username|email|totp|<label>|notes)
		want := strings.TrimSpace(*args.field)
		if strings.EqualFold(want, "notes") || strings.EqualFold(want, "note") {
			copySecretWithAutoClear(logger, args, entry.Note, true)
			return
		}
		var match *enpass.Card
		for i := range itemFields {
			if strings.EqualFold(itemFields[i].Label, want) {
				match = &itemFields[i]
				break
			}
		}
		if match == nil {
			for i := range itemFields {
				if strings.EqualFold(itemFields[i].Type, want) {
					match = &itemFields[i]
					break
				}
			}
		}
		if match == nil {
			logger.Fatalf("field %q not found in %q", want, entry.Title)
		}
		val, err := match.Decrypt()
		if err != nil {
			logger.WithError(err).Fatal("could not decrypt field")
		}
		if match.Type == "totp" {
			code, err := enpass.ComputeTOTP(val, time.Now())
			if err != nil {
				logger.WithError(err).Fatal("could not compute TOTP code")
			}
			copySecretWithAutoClear(logger, args, code, true)
			return
		}
		copySecretWithAutoClear(logger, args, val, match.Sensitive || match.Type == "password")
		return
	}

	// Default password copy with interactive disambiguation & auto-clear.
	card, err := pickUniqueEntry(vault, *args.cardType, args.filters, args)
	if err != nil {
		logger.WithError(err).Fatal("could not retrieve unique card")
	}
	decrypted, err := card.Decrypt()
	if err != nil {
		logger.WithError(err).Fatal("could not decrypt card")
	}
	copySecretWithAutoClear(logger, args, decrypted, true)
}
