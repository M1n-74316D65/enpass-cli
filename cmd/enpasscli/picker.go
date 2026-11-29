package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/hazcod/enpass-cli/pkg/enpass"
	"golang.org/x/term"
)

// pickUniqueEntry returns the matching non-deleted, non-trashed (and by default
// non-archived) entry. When multiple entries match and stdin/stderr is an
// interactive TTY (and -nonInteractive is false), it shows a compact numbered
// selector instead of aborting.
func pickUniqueEntry(vault *enpass.Vault, cardType string, filters []string, args *Args) (*enpass.Card, error) {
	cards, err := vault.GetEntries(cardType, filters)
	if err != nil {
		return nil, err
	}

	var active []enpass.Card
	for _, c := range cards {
		if c.IsDeleted() || c.IsTrashed() {
			continue
		}
		if c.IsArchived() && !*args.archived {
			continue
		}
		active = append(active, c)
	}

	if len(active) == 0 {
		return nil, errors.New("card not found")
	}
	if len(active) == 1 {
		return &active[0], nil
	}

	if *args.nonInteractive || !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, errors.New("multiple cards match that title")
	}

	sort.SliceStable(active, func(i, j int) bool {
		return strings.ToLower(active[i].Title) < strings.ToLower(active[j].Title)
	})

	fmt.Fprintln(os.Stderr, "Multiple entries match:")
	for i, c := range active {
		sub := ""
		if c.Subtitle != "" {
			sub = " (" + c.Subtitle + ")"
		}
		fmt.Fprintf(os.Stderr, "  [%d] %s%s [%s]\n", i+1, c.Title, sub, c.Category)
	}
	fmt.Fprintf(os.Stderr, "Select [1-%d] (empty to cancel): ", len(active))

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return nil, errors.New("selection cancelled")
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, errors.New("selection cancelled")
	}
	idx, err := strconv.Atoi(line)
	if err != nil || idx < 1 || idx > len(active) {
		return nil, fmt.Errorf("invalid selection %q", line)
	}
	chosen := active[idx-1]
	return &chosen, nil
}
