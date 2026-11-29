package main

import (
	"flag"
	"strings"
)

// subcommandFlagOwners are commands that parse their own flags from args.filters
// (or pass args verbatim like ssh-sign / run). We do not hoist flags after these commands.
var subcommandFlagOwners = map[string]bool{
	cmdSSHAgent:        true,
	cmdSSHImport:       true,
	cmdSSHKeygen:       true,
	cmdSSHPub:          true,
	cmdSSHSign:         true,
	cmdSSHSetup:        true,
	cmdSSHSyncConfig:   true,
	cmdSSHGitSetup:     true,
	cmdSSHStatus:       true,
	cmdSSHLock:         true,
	cmdSSHReload:       true,
	cmdSSHDoctor:       true,
	cmdRun:             true,
	cmdInject:          true,
	cmdRead:            true,
	cmdGenerate:        true,
	cmdTOTP:            true,
	cmdInit:            true,
	cmdUnlock:          true,
	cmdLock:            true,
	cmdStatus:          true,
	cmdCompletion:      true,
	cmdAttach:          true,
	cmdClearClipboard:  true,
	cmdSessionDaemon:   true,
}

// normalizeCLIArgs reorders global flags placed after classic subcommands (such
// as `enpasscli create -title="Foo"` or `enpasscli list -detailed`) so Go's
// stdlib flag.FlagSet parses them cleanly, while preserving 100% backwards
// compatibility with flags placed before the command and with `--` passthrough.
func normalizeCLIArgs(fs *flag.FlagSet, rawArgs []string) []string {
	boolFlags := make(map[string]bool)
	valueFlags := make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		} else {
			valueFlags[f.Name] = true
		}
	})

	var (
		globalFlags []string
		cmdName     string
		rest        []string
	)

	i := 0
	for i < len(rawArgs) {
		arg := rawArgs[i]
		if arg == "--" {
			rest = append(rest, rawArgs[i:]...)
			break
		}

		// Before we have seen the command, consume global flags.
		if cmdName == "" {
			if strings.HasPrefix(arg, "-") && arg != "-" {
				name, hasEq := splitFlagName(arg)
				if boolFlags[name] {
					globalFlags = append(globalFlags, arg)
					i++
					continue
				}
				if valueFlags[name] {
					globalFlags = append(globalFlags, arg)
					if !hasEq && i+1 < len(rawArgs) {
						i++
						globalFlags = append(globalFlags, rawArgs[i])
					}
					i++
					continue
				}
				// Unknown flag before command: leave as-is for flag.Parse error reporting.
				globalFlags = append(globalFlags, arg)
				i++
				continue
			}
			cmdName = strings.ToLower(arg)
			if subcommandFlagOwners[cmdName] {
				// Leave all subsequent tokens untouched for the subcommand's own FlagSet.
				rest = append(rest, rawArgs[i+1:]...)
				break
			}
			i++
			continue
		}

		// After a classic command: hoist recognized global flags.
		if strings.HasPrefix(arg, "-") && arg != "-" {
			name, hasEq := splitFlagName(arg)
			if boolFlags[name] {
				globalFlags = append(globalFlags, arg)
				i++
				continue
			}
			if valueFlags[name] {
				globalFlags = append(globalFlags, arg)
				if !hasEq && i+1 < len(rawArgs) {
					i++
					globalFlags = append(globalFlags, rawArgs[i])
				}
				i++
				continue
			}
		}

		rest = append(rest, arg)
		i++
	}

	out := make([]string, 0, len(globalFlags)+1+len(rest))
	out = append(out, globalFlags...)
	if cmdName != "" {
		out = append(out, cmdName)
	}
	out = append(out, rest...)
	return out
}

func splitFlagName(arg string) (name string, hasEq bool) {
	s := strings.TrimLeft(arg, "-")
	if eq := strings.IndexByte(s, '='); eq >= 0 {
		return s[:eq], true
	}
	return s, false
}
