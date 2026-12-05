package main

import (
	"flag"
	"strings"
)

// subcommandFlagOwners are commands that parse their own flags from args.filters
// (or pass args verbatim like ssh-sign / run).
var subcommandFlagOwners = map[string]bool{
	cmdSSHAgent:       true,
	cmdSSHImport:      true,
	cmdSSHKeygen:      true,
	cmdSSHPub:         true,
	cmdSSHSign:        true,
	cmdSSHSetup:       true,
	cmdSSHSyncConfig:  true,
	cmdSSHGitSetup:    true,
	cmdSSHStatus:      true,
	cmdSSHLock:        true,
	cmdSSHReload:      true,
	cmdSSHDoctor:      true,
	cmdSSHUI:          true,
	cmdEnv:            true,
	cmdShellInit:      true,
	cmdRun:            true,
	cmdInject:         true,
	cmdRead:           true,
	cmdGenerate:       true,
	cmdTOTP:           true,
	cmdInit:           true,
	cmdUnlock:         true,
	cmdLock:           true,
	cmdStatus:         true,
	cmdCompletion:     true,
	cmdAttach:         true,
	cmdClearClipboard: true,
	cmdSessionDaemon:  true,
}

// passthroughSubcommands never hoist global flags after the command token.
var passthroughSubcommands = map[string]bool{
	cmdRun:     true,
	cmdSSHSign: true,
}

// subcommandLocalFlags lists global flag names shadowed by a subcommand's own FlagSet.
var subcommandLocalFlags = map[string]map[string]bool{
	cmdSSHImport: {"title": true, "notes": true},
	cmdSSHKeygen: {"title": true, "notes": true},
	cmdInit:      {"vault": true, "clear": true},
}

// normalizeCLIArgs reorders global flags placed after subcommands so Go's
// stdlib flag.FlagSet parses them cleanly, while preserving 100% backwards
// compatibility with flags placed before the command and with `--` passthrough.
func normalizeCLIArgs(fs *flag.FlagSet, rawArgs []string) []string {
	boolFlags, valueFlags := collectFlagTypes(fs)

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
					if !hasEq && (i+1 >= len(rawArgs) || rawArgs[i+1] == "--") {
						rest = append(rest, arg)
						i++
						continue
					}
					globalFlags = append(globalFlags, arg)
					if !hasEq {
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
			if passthroughSubcommands[cmdName] {
				rest = append(rest, rawArgs[i+1:]...)
				break
			}
			i++
			continue
		}

		// After a command: hoist unambiguous global flags (unless shadowed by subcommand).
		if strings.HasPrefix(arg, "-") && arg != "-" {
			name, hasEq := splitFlagName(arg)
			shadowed := subcommandFlagOwners[cmdName] && subcommandLocalFlags[cmdName][name]
			if !shadowed && boolFlags[name] {
				globalFlags = append(globalFlags, arg)
				i++
				continue
			}
			if !shadowed && valueFlags[name] {
				if !hasEq && (i+1 >= len(rawArgs) || rawArgs[i+1] == "--") {
					rest = append(rest, arg)
					i++
					continue
				}
				globalFlags = append(globalFlags, arg)
				if !hasEq {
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

// reorderFlagsForFlagSet moves flags recognized by fs (and their values) ahead of
// positional arguments, stopping at "--".
func reorderFlagsForFlagSet(fs *flag.FlagSet, rawArgs []string) []string {
	boolFlags, valueFlags := collectFlagTypes(fs)
	var flagsPart, posPart []string

	for i := 0; i < len(rawArgs); i++ {
		arg := rawArgs[i]
		if arg == "--" {
			posPart = append(posPart, rawArgs[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			name, hasEq := splitFlagName(arg)
			if boolFlags[name] {
				flagsPart = append(flagsPart, arg)
				continue
			}
			if valueFlags[name] {
				if !hasEq && (i+1 >= len(rawArgs) || rawArgs[i+1] == "--") {
					posPart = append(posPart, arg)
					continue
				}
				flagsPart = append(flagsPart, arg)
				if !hasEq {
					i++
					flagsPart = append(flagsPart, rawArgs[i])
				}
				continue
			}
		}
		posPart = append(posPart, arg)
	}

	return append(flagsPart, posPart...)
}

func collectFlagTypes(fs *flag.FlagSet) (boolFlags, valueFlags map[string]bool) {
	boolFlags = make(map[string]bool)
	valueFlags = make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		} else {
			valueFlags[f.Name] = true
		}
	})
	return boolFlags, valueFlags
}

func splitFlagName(arg string) (name string, hasEq bool) {
	var s string
	switch {
	case strings.HasPrefix(arg, "--"):
		s = arg[2:]
	case strings.HasPrefix(arg, "-"):
		s = arg[1:]
	default:
		return "", false
	}
	if s == "" || strings.HasPrefix(s, "-") {
		return "", false
	}
	if eq := strings.IndexByte(s, '='); eq >= 0 {
		return s[:eq], true
	}
	return s, false
}
