package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/hazcod/enpass-cli/pkg/config"
	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/sirupsen/logrus"
)

func runAttachCommand(logger *logrus.Logger, vault *enpass.Vault, args *Args) {
	if len(args.filters) == 0 {
		logger.Fatal("attach requires a subcommand: 'attach list [filter]' or 'attach get <filter> <filename> [-o path]'")
	}

	sub := strings.ToLower(strings.TrimSpace(args.filters[0]))
	subArgs := args.filters[1:]

	switch sub {
	case "list":
		var entryUUIDFilter string
		if len(subArgs) > 0 {
			entry, err := pickUniqueEntry(vault, "", subArgs, args)
			if err != nil {
				logger.WithError(err).Fatal("could not find matching entry")
			}
			entryUUIDFilter = entry.UUID
		}
		atts, err := vault.GetAttachments()
		if err != nil {
			logger.WithError(err).Fatal("could not list attachments")
		}
		count := 0
		for _, a := range atts {
			if entryUUIDFilter != "" && a.ItemUUID != entryUUIDFilter {
				continue
			}
			loc := "external"
			if a.Internal {
				loc = "inline"
			}
			fmt.Printf("%s\t%s\t%dB\t%s\n", a.ItemUUID, a.Name, a.Size, loc)
			count++
		}
		if count == 0 {
			logger.Info("no attachments found")
		}

	case "get":
		fs := flag.NewFlagSet("attach get", flag.ExitOnError)
		outFile := fs.String("o", "", "Output file path (defaults to stdout).")
		force := fs.Bool("f", false, "Overwrite output file if it already exists.")
		if err := fs.Parse(reorderFlagsForFlagSet(fs, subArgs)); err != nil {
			logger.WithError(err).Fatal("could not parse attach get flags")
		}
		if fs.NArg() < 2 {
			logger.Fatal("usage: enpass-cli attach get [-o file] [-f] <entry-filter> <attachment-name>")
		}
		entry, err := pickUniqueEntry(vault, "", []string{fs.Arg(0)}, args)
		if err != nil {
			logger.WithError(err).Fatal("could not find matching entry")
		}
		wantName := fs.Arg(1)
		atts, err := vault.GetAttachments()
		if err != nil {
			logger.WithError(err).Fatal("could not query attachments")
		}
		var found *enpass.Attachment
		for i := range atts {
			if atts[i].ItemUUID == entry.UUID && strings.EqualFold(atts[i].Name, wantName) {
				found = &atts[i]
				break
			}
		}
		if found == nil {
			logger.Fatalf("attachment %q not found on entry %q", wantName, entry.Title)
		}
		data, err := vault.ReadAttachment(*found)
		if err != nil {
			logger.WithError(err).Fatal("could not read attachment")
		}
		if *outFile == "" {
			if _, err := os.Stdout.Write(data); err != nil {
				logger.WithError(err).Fatal("could not write attachment to stdout")
			}
			return
		}
		dest := config.ExpandPath(*outFile)
		if !*force {
			if _, statErr := os.Lstat(dest); statErr == nil {
				logger.Fatalf("output file %q already exists (pass -f to overwrite)", dest)
			}
		}
		if err := writeFileAtomic(dest, data, 0o600); err != nil {
			logger.WithError(err).Fatal("could not write attachment file")
		}
		fmt.Printf("Wrote %s (%d bytes)\n", dest, len(data))

	default:
		logger.Fatalf("unknown attach subcommand %q (expected 'list' or 'get')", sub)
	}
}
