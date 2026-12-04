package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"text/tabwriter"

	"github.com/sirupsen/logrus"
	"golang.org/x/term"
)

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)

func sanitizeCell(s string) string {
	s = ansiEscapeRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\r' || r == '\n' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func useTableOutput(args *Args) bool {
	if *args.compact {
		return false
	}
	if args.cfg != nil && strings.EqualFold(args.cfg.Output, "compact") {
		return false
	}
	return true
}

func outputTable(logger *logrus.Logger, entries []entryView, args *Args, includeSensitive bool) {
	type compactRow struct {
		Title    string `json:"title"`
		Login    string `json:"login"`
		Category string `json:"category"`
		Label    string `json:"label"`
		Type     string `json:"type"`
		Password string `json:"password,omitempty"`
	}

	rows := make([]compactRow, 0, len(entries))
	for _, e := range entries {
		anchor := anchorField(e.Fields)
		row := compactRow{
			Title:    e.Title,
			Login:    e.Subtitle,
			Category: e.Category,
		}
		if anchor != nil {
			row.Label = anchor.Label
			row.Type = anchor.Type
			if anchor.Sensitive && includeSensitive {
				row.Password = anchor.Value
			}
		}
		rows = append(rows, row)
	}

	if *args.jsonOutput {
		jsonData, err := json.Marshal(rows)
		if err != nil {
			logger.WithError(err).Fatal("could not marshal JSON data")
		}
		fmt.Println(string(jsonData))
		return
	}

	if !useTableOutput(args) {
		for _, r := range rows {
			format := "> title: %s  login: %s  cat.: %s  label: %s  type: %s"
			vals := []any{r.Title, r.Login, r.Category, r.Label, r.Type}
			if r.Password != "" {
				format += "  password: %s"
				vals = append(vals, r.Password)
			}
			logger.Printf(format, vals...)
		}
		return
	}

	if len(rows) == 0 {
		return
	}

	isTTY := term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("NO_COLOR") == ""
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if includeSensitive {
		if isTTY {
			fmt.Fprintln(w, "\x1b[1mTITLE\tLOGIN\tCATEGORY\tPASSWORD\x1b[0m")
		} else {
			fmt.Fprintln(w, "TITLE\tLOGIN\tCATEGORY\tPASSWORD")
		}
		for _, r := range rows {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", sanitizeCell(r.Title), sanitizeCell(r.Login), sanitizeCell(r.Category), sanitizeCell(r.Password))
		}
	} else {
		if isTTY {
			fmt.Fprintln(w, "\x1b[1mTITLE\tLOGIN\tCATEGORY\x1b[0m")
		} else {
			fmt.Fprintln(w, "TITLE\tLOGIN\tCATEGORY")
		}
		for _, r := range rows {
			fmt.Fprintf(w, "%s\t%s\t%s\n", sanitizeCell(r.Title), sanitizeCell(r.Login), sanitizeCell(r.Category))
		}
	}
	_ = w.Flush()
}
