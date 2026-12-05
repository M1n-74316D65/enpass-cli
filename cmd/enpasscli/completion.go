package main

import (
	"fmt"
	"strings"

	"github.com/sirupsen/logrus"
)

type cliFlagSpec struct {
	Name   string // flag name with leading "-" (e.g. "-vault", "-json")
	Desc   string
	Takes  string   // optional value hint ("PATH", "SHELL", etc.)
	Values []string // optional discrete enum values
}

type cliCommandSpec struct {
	Name    string
	Desc    string
	Subcmds []string
	Flags   []cliFlagSpec
}

var supportedCompletionShells = []string{"bash", "zsh", "fish", "powershell", "nushell"}

var globalCLIFlags = []cliFlagSpec{
	{Name: "-config", Desc: "Path to unified config.toml", Takes: "PATH"},
	{Name: "-vault", Desc: "Vault path or configured name", Takes: "VAULT"},
	{Name: "-keyfile", Desc: "Path to vault keyfile", Takes: "PATH"},
	{Name: "-type", Desc: "Card type filter", Takes: "TYPE"},
	{Name: "-log", Desc: "Log level", Takes: "LEVEL", Values: []string{"trace", "debug", "info", "warn", "error", "fatal", "panic"}},
	{Name: "-json", Desc: "Output as JSON"},
	{Name: "-compact", Desc: "Use legacy single-line output"},
	{Name: "-nonInteractive", Desc: "Disable interactive prompts"},
	{Name: "-pin", Desc: "Enable PIN unlock"},
	{Name: "-biometric", Desc: "Enable macOS Touch ID unlock"},
	{Name: "-keyring", Desc: "Enable OS keyring unlock"},
	{Name: "-and", Desc: "Combine filters with AND"},
	{Name: "-exact", Desc: "Match filters exactly"},
	{Name: "-sort", Desc: "Sort entries by title"},
	{Name: "-trashed", Desc: "Include trashed entries"},
	{Name: "-archived", Desc: "Include archived entries"},
	{Name: "-detailed", Desc: "Show all fields in list/show"},
	{Name: "-clipboardPrimary", Desc: "Use X11/Wayland primary selection"},
	{Name: "-clear", Desc: "Clipboard auto-clear duration", Takes: "DURATION"},
	{Name: "-chain", Desc: "Copy password then TOTP on Enter"},
	{Name: "-field", Desc: "Field label/type to extract", Takes: "LABEL"},
	{Name: "-title", Desc: "Entry title for create/edit", Takes: "TITLE"},
	{Name: "-login", Desc: "Username/email for create/edit", Takes: "LOGIN"},
	{Name: "-password", Desc: "Password for create/edit", Takes: "PASSWORD"},
	{Name: "-generate", Desc: "Generate random password"},
	{Name: "-url", Desc: "URL for create/edit", Takes: "URL"},
	{Name: "-notes", Desc: "Notes for create/edit", Takes: "NOTES"},
	{Name: "-category", Desc: "Category for create/edit", Takes: "CATEGORY"},
	{Name: "-force", Desc: "Skip confirmation prompts"},
}

var cliCommandSpecs = []cliCommandSpec{
	{
		Name: cmdInit, Desc: "Interactive setup wizard (writes config.toml)",
		Flags: []cliFlagSpec{
			{Name: "-vault", Desc: "Vault directory path", Takes: "PATH"},
			{Name: "-out", Desc: "Output config.toml path", Takes: "PATH"},
			{Name: "-unlock", Desc: "Unlock mode", Takes: "MODE", Values: []string{"biometric", "keyring", "pin", "prompt"}},
			{Name: "-clear", Desc: "Default clipboard clear duration", Takes: "DURATION"},
		},
	},
	{
		Name: cmdUnlock, Desc: "Unlock vault(s) into the in-memory session daemon",
		Flags: []cliFlagSpec{
			{Name: "-timeout", Desc: "Session TTL duration", Takes: "DURATION"},
			{Name: "-all", Desc: "Unlock all configured vaults"},
		},
	},
	{Name: cmdLock, Desc: "Lock the session daemon and SSH agent"},
	{Name: cmdStatus, Desc: "Show session daemon and SSH agent status"},
	{Name: cmdList, Desc: "List vault entries (passwords hidden)"},
	{Name: cmdShow, Desc: "Show vault entries with passwords & TOTP codes"},
	{Name: cmdCopy, Desc: "Copy password or field to clipboard"},
	{Name: cmdPass, Desc: "Print entry password to stdout"},
	{
		Name: cmdTOTP, Desc: "Print, copy (-copy), or watch (-watch) TOTP code",
		Flags: []cliFlagSpec{
			{Name: "-copy", Desc: "Copy TOTP code to clipboard"},
			{Name: "-watch", Desc: "Live-watch TOTP code countdown"},
		},
	},
	{
		Name: cmdEnv, Desc: "Print entry fields as shell-safe env assignments",
		Flags: []cliFlagSpec{
			{Name: "-shell", Desc: "Target shell syntax", Takes: "SHELL", Values: []string{"posix", "bash", "zsh", "fish", "powershell"}},
		},
	},
	{Name: cmdUI, Desc: "Launch interactive 2-pane vault TUI"},
	{Name: cmdCreate, Desc: "Create a new vault entry"},
	{Name: cmdEdit, Desc: "Edit an existing vault entry"},
	{Name: cmdTrash, Desc: "Move an entry to trash"},
	{Name: cmdRestore, Desc: "Restore a trashed entry"},
	{Name: cmdDelete, Desc: "Permanently delete a trashed entry"},
	{
		Name: cmdGenerate, Desc: "Generate password or Diceware passphrase",
		Flags: []cliFlagSpec{
			{Name: "-length", Desc: "Password length", Takes: "N"},
			{Name: "-passphrase", Desc: "Generate Diceware passphrase"},
			{Name: "-words", Desc: "Word count for passphrase", Takes: "N"},
			{Name: "-capitalize", Desc: "Capitalize passphrase words"},
			{Name: "-number", Desc: "Include digit in passphrase"},
			{Name: "-copy", Desc: "Copy generated secret to clipboard"},
		},
	},
	{
		Name: cmdRead, Desc: "Resolve an enpass:// secret reference URI",
		Flags: []cliFlagSpec{{Name: "-no-newline", Desc: "Omit trailing newline"}},
	},
	{
		Name: cmdRun, Desc: "Run command with enpass:// env vars and output masking",
		Flags: []cliFlagSpec{
			{Name: "-env-file", Desc: "Path to .env template file", Takes: "PATH"},
			{Name: "-no-masking", Desc: "Disable secret output masking"},
		},
	},
	{
		Name: cmdInject, Desc: "Render {{ enpass://... }} placeholders in templates",
		Flags: []cliFlagSpec{
			{Name: "-i", Desc: "Input template file", Takes: "PATH"},
			{Name: "-o", Desc: "Output file path", Takes: "PATH"},
			{Name: "-f", Desc: "Overwrite existing output file"},
		},
	},
	{
		Name: cmdAttach, Desc: "List or extract vault attachments",
		Subcmds: []string{"list", "get"},
		Flags: []cliFlagSpec{
			{Name: "-o", Desc: "Output file path", Takes: "PATH"},
			{Name: "-f", Desc: "Overwrite existing file"},
		},
	},
	{
		Name: cmdSSHAgent, Desc: "Run vault-backed SSH agent",
		Flags: []cliFlagSpec{
			{Name: "-socket", Desc: "SSH agent socket path", Takes: "PATH"},
			{Name: "-agent-config", Desc: "Path to agent config", Takes: "PATH"},
			{Name: "-auto-lock", Desc: "Idle auto-lock duration", Takes: "DURATION"},
			{Name: "-approval", Desc: "Approval mode", Takes: "MODE", Values: []string{"per-app", "per-request", "once", "never"}},
			{Name: "-tag", Desc: "Filter keys by Enpass tag", Takes: "TAG"},
		},
	},
	{
		Name: cmdSSHImport, Desc: "Import an existing SSH private key into the vault",
		Flags: []cliFlagSpec{
			{Name: "-title", Desc: "Enpass entry title", Takes: "TITLE"},
			{Name: "-file", Desc: "Private key file path", Takes: "PATH"},
			{Name: "-url", Desc: "ssh://user@host[:port] bookmark URL", Takes: "URL"},
			{Name: "-tag", Desc: "Enpass tag", Takes: "TAG"},
			{Name: "-notes", Desc: "Optional notes", Takes: "TEXT"},
			{Name: "-keep-passphrase", Desc: "Save passphrase in entry"},
		},
	},
	{
		Name: cmdSSHKeygen, Desc: "Generate a new SSH key directly in the vault",
		Flags: []cliFlagSpec{
			{Name: "-title", Desc: "Enpass entry title", Takes: "TITLE"},
			{Name: "-algo", Desc: "Key algorithm", Takes: "ALGO", Values: []string{"ed25519", "ecdsa", "rsa4096", "rsa2048"}},
			{Name: "-url", Desc: "ssh://user@host[:port] bookmark URL", Takes: "URL"},
			{Name: "-tag", Desc: "Enpass tag", Takes: "TAG"},
			{Name: "-notes", Desc: "Optional notes", Takes: "TEXT"},
		},
	},
	{
		Name: cmdSSHPub, Desc: "Print OpenSSH public keys from vault",
		Flags: []cliFlagSpec{{Name: "-tag", Desc: "Filter by Enpass tag", Takes: "TAG"}},
	},
	{Name: cmdSSHSign, Desc: "Git gpg.ssh.program signing wrapper"},
	{
		Name: cmdSSHSetup, Desc: "Install SSH agent OS service & ~/.ssh/config Include",
		Flags: []cliFlagSpec{
			{Name: "-socket", Desc: "SSH agent socket path", Takes: "PATH"},
			{Name: "-uninstall", Desc: "Remove OS service and managed SSH config"},
		},
	},
	{
		Name: cmdSSHSyncConfig, Desc: "Export .pub stubs & ~/.ssh/enpass/config bookmarks",
		Flags: []cliFlagSpec{
			{Name: "-socket", Desc: "SSH agent socket path", Takes: "PATH"},
			{Name: "-ssh-dir", Desc: "Target ~/.ssh directory", Takes: "PATH"},
		},
	},
	{
		Name: cmdSSHGitSetup, Desc: "Configure Git SSH commit signing",
		Flags: []cliFlagSpec{
			{Name: "-local", Desc: "Configure current repository only"},
			{Name: "-email", Desc: "Signer email for allowed_signers", Takes: "EMAIL"},
			{Name: "-socket", Desc: "SSH agent socket path", Takes: "PATH"},
		},
	},
	{
		Name: cmdSSHStatus, Desc: "Show SSH agent status & recent signing activity",
		Flags: []cliFlagSpec{{Name: "-socket", Desc: "SSH agent socket path", Takes: "PATH"}},
	},
	{
		Name: cmdSSHLock, Desc: "Lock the running SSH agent",
		Flags: []cliFlagSpec{{Name: "-socket", Desc: "SSH agent socket path", Takes: "PATH"}},
	},
	{
		Name: cmdSSHReload, Desc: "Reload keys in the running SSH agent",
		Flags: []cliFlagSpec{{Name: "-socket", Desc: "SSH agent socket path", Takes: "PATH"}},
	},
	{
		Name: cmdSSHDoctor, Desc: "Run SSH agent, socket, config, and Git diagnostics",
		Flags: []cliFlagSpec{{Name: "-socket", Desc: "SSH agent socket path", Takes: "PATH"}},
	},
	{
		Name: cmdSSHUI, Desc: "Launch interactive SSH agent monitor & control TUI",
		Flags: []cliFlagSpec{
			{Name: "-socket", Desc: "SSH agent socket path", Takes: "PATH"},
			{Name: "-ssh-dir", Desc: "Target ~/.ssh directory", Takes: "PATH"},
		},
	},
	{
		Name: cmdCompletion, Desc: "Output shell completion script",
		Subcmds: supportedCompletionShells,
	},
	{
		Name: cmdShellInit, Desc: "Output or install shell integration script",
		Subcmds: supportedCompletionShells,
		Flags: []cliFlagSpec{
			{Name: "-socket", Desc: "SSH agent socket path override", Takes: "PATH"},
			{Name: "-no-ssh-agent", Desc: "Omit SSH_AUTH_SOCK setup"},
			{Name: "-no-completion", Desc: "Omit tab completions"},
			{Name: "-no-helpers", Desc: "Omit helper functions (enpass-env)"},
			{Name: "-keybindings", Desc: "Enable interactive UI keybindings"},
			{Name: "-bind-ui", Desc: "Key sequence for vault TUI", Takes: "SEQ"},
			{Name: "-bind-ssh-ui", Desc: "Key sequence for SSH agent TUI", Takes: "SEQ"},
			{Name: "-install", Desc: "Install block into shell RC file"},
			{Name: "-uninstall", Desc: "Remove block from shell RC file"},
			{Name: "-rc", Desc: "Target shell RC file override", Takes: "PATH"},
		},
	},
	{Name: cmdDryRun, Desc: "Test opening vault without reading entries"},
	{Name: cmdVersion, Desc: "Print version and build metadata"},
	{Name: cmdHelp, Desc: "Print usage help"},
}

func runCompletionCommand(logger *logrus.Logger, args *Args) {
	if len(args.filters) == 0 {
		logger.Fatalf("completion requires a shell argument: %s", strings.Join(supportedCompletionShells, ", "))
	}
	script, err := generateCompletionScript(args.filters[0])
	if err != nil {
		logger.WithError(err).Fatal("could not generate completion script")
	}
	fmt.Print(script)
}

func normalizeShellName(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "bash":
		return "bash", nil
	case "zsh":
		return "zsh", nil
	case "fish":
		return "fish", nil
	case "powershell", "pwsh":
		return "powershell", nil
	case "nushell", "nu":
		return "nushell", nil
	default:
		return "", fmt.Errorf("unsupported shell %q (expected %s)", raw, strings.Join(supportedCompletionShells, ", "))
	}
}

func generateCompletionScript(rawShell string) (string, error) {
	sh, err := normalizeShellName(rawShell)
	if err != nil {
		return "", err
	}

	switch sh {
	case "bash":
		return buildBashCompletion(), nil
	case "zsh":
		return buildZshCompletion(), nil
	case "fish":
		return buildFishCompletion(), nil
	case "powershell":
		return buildPowerShellCompletion(), nil
	case "nushell":
		return buildNushellCompletion(), nil
	default:
		return "", fmt.Errorf("unsupported shell %q", sh)
	}
}

func allCommandNames() []string {
	out := make([]string, len(cliCommandSpecs))
	for i, c := range cliCommandSpecs {
		out[i] = c.Name
	}
	return out
}

func allGlobalFlagTokens() []string {
	out := make([]string, len(globalCLIFlags))
	for i, f := range globalCLIFlags {
		if f.Takes != "" {
			out[i] = f.Name + "="
		} else {
			out[i] = f.Name
		}
	}
	return out
}

func buildBashCompletion() string {
	cmds := strings.Join(allCommandNames(), " ")
	globals := strings.Join(allGlobalFlagTokens(), " ")

	var subCases strings.Builder
	for _, c := range cliCommandSpecs {
		if len(c.Subcmds) == 0 && len(c.Flags) == 0 {
			continue
		}
		var words []string
		words = append(words, c.Subcmds...)
		for _, f := range c.Flags {
			if f.Takes != "" {
				words = append(words, f.Name+"=")
			} else {
				words = append(words, f.Name)
			}
		}
		fmt.Fprintf(&subCases, "        %s)\n            opts=\"%s ${globals}\"\n            ;;\n", c.Name, strings.Join(words, " "))
	}

	return fmt.Sprintf(`_enpasscli_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local cmds="%s"
    local globals="%s"

    # Handle -flag=value completions (Bash 3.2 compatible).
    case "$cur" in
        -shell=*)
            local val="${cur#-shell=}"
            COMPREPLY=( $(compgen -P "-shell=" -W "posix bash zsh fish powershell" -- "$val") )
            return 0
            ;;
        -algo=*)
            local val="${cur#-algo=}"
            COMPREPLY=( $(compgen -P "-algo=" -W "ed25519 ecdsa rsa4096 rsa2048" -- "$val") )
            return 0
            ;;
        -approval=*)
            local val="${cur#-approval=}"
            COMPREPLY=( $(compgen -P "-approval=" -W "per-app per-request once never" -- "$val") )
            return 0
            ;;
        -unlock=*)
            local val="${cur#-unlock=}"
            COMPREPLY=( $(compgen -P "-unlock=" -W "biometric keyring pin prompt" -- "$val") )
            return 0
            ;;
        -log=*)
            local val="${cur#-log=}"
            COMPREPLY=( $(compgen -P "-log=" -W "trace debug info warn error fatal panic" -- "$val") )
            return 0
            ;;
    esac

    local cmd=""
    local i=1
    while [ "$i" -lt "$COMP_CWORD" ]; do
        local w="${COMP_WORDS[$i]}"
        case "$w" in
            -*) ;;
            *)
                cmd="$w"
                break
                ;;
        esac
        i=$((i + 1))
    done

    if [ -z "$cmd" ]; then
        if [[ "$cur" == -* ]]; then
            COMPREPLY=( $(compgen -W "$globals" -- "$cur") )
        else
            COMPREPLY=( $(compgen -W "$cmds" -- "$cur") )
        fi
        return 0
    fi

    local opts="$globals"
    case "$cmd" in
%s    esac
    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
    return 0
}
complete -o default -F _enpasscli_completions enpasscli
complete -o default -F _enpasscli_completions enpass-cli
`, cmds, globals, subCases.String())
}

func zshArgDescEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `[`, `\[`, `]`, `\]`, `:`, `\:`)
	return shellQuote(r.Replace(s))
}

func formatZshFlagSpec(f cliFlagSpec) string {
	desc := zshArgDescEscape(f.Desc)
	if f.Takes == "" {
		return fmt.Sprintf("'%s[%s]'", f.Name, desc)
	}
	if len(f.Values) > 0 {
		return fmt.Sprintf("'%s=[%s]:%s:(%s)'", f.Name, desc, f.Takes, strings.Join(f.Values, " "))
	}
	if f.Takes == "PATH" {
		return fmt.Sprintf("'%s=[%s]:%s:_files'", f.Name, desc, f.Takes)
	}
	return fmt.Sprintf("'%s=[%s]:%s:'", f.Name, desc, f.Takes)
}

func buildZshCompletion() string {
	var cmdLines strings.Builder
	for _, c := range cliCommandSpecs {
		fmt.Fprintf(&cmdLines, "        '%s:%s'\n", c.Name, shellQuote(c.Desc))
	}

	var globalLines strings.Builder
	for _, f := range globalCLIFlags {
		fmt.Fprintf(&globalLines, "        %s\n", formatZshFlagSpec(f))
	}

	var subCases strings.Builder
	for _, c := range cliCommandSpecs {
		if len(c.Subcmds) == 0 && len(c.Flags) == 0 {
			continue
		}
		fmt.Fprintf(&subCases, "                %s)\n", c.Name)
		if len(c.Flags) > 0 {
			subCases.WriteString("                    _arguments \\\n")
			for _, f := range c.Flags {
				fmt.Fprintf(&subCases, "                        %s \\\n", formatZshFlagSpec(f))
			}
			if len(c.Subcmds) > 0 {
				fmt.Fprintf(&subCases, "                        '1:subcommand:(%s)' \\\n", strings.Join(c.Subcmds, " "))
			}
			subCases.WriteString("                        '*:arg:_default'\n")
		} else {
			fmt.Fprintf(&subCases, "                    _values 'subcommand' %s\n", strings.Join(c.Subcmds, " "))
		}
		subCases.WriteString("                    ;;\n")
	}

	return fmt.Sprintf(`#compdef enpasscli enpass-cli
_enpasscli() {
    local context state state_descr line
    typeset -A opt_args

    local -a commands
    commands=(
%s    )
    local -a global_flags
    global_flags=(
%s    )

    _arguments -C \
        "${global_flags[@]}" \
        '1:command:->cmd' \
        '*::arg:->args'

    case "$state" in
        cmd)
            _describe -t commands 'enpasscli command' commands
            ;;
        args)
            case "${line[1]}" in
%s                *)
                    _arguments "${global_flags[@]}" '*:arg:_default'
                    ;;
            esac
            ;;
    esac
}
if [[ "${funcstack[1]:-}" == "_enpasscli" ]]; then
    _enpasscli "$@"
elif (( $+functions[compdef] )); then
    compdef _enpasscli enpasscli enpass-cli
fi
`, cmdLines.String(), globalLines.String(), subCases.String())
}

func buildFishCompletion() string {
	var b strings.Builder
	bins := []string{"enpasscli", "enpass-cli"}

	for _, bin := range bins {
		fmt.Fprintf(&b, "complete -c %s -f\n", bin)
		for _, f := range globalCLIFlags {
			flagName := strings.TrimPrefix(f.Name, "-")
			// Go stdlib flags use single dash (`-vault`), so `-o <name>` completes `-vault` in fish.
			line := fmt.Sprintf("complete -c %s -o '%s' -d '%s'", bin, fishQuote(flagName), fishQuote(f.Desc))
			if len(f.Values) > 0 {
				line += fmt.Sprintf(" -xa '%s'", strings.Join(f.Values, " "))
			} else if f.Takes != "" {
				line += " -r"
			}
			b.WriteString(line + "\n")
		}
		for _, c := range cliCommandSpecs {
			fmt.Fprintf(&b, "complete -c %s -n '__fish_use_subcommand' -a '%s' -d '%s'\n", bin, c.Name, fishQuote(c.Desc))
			for _, sub := range c.Subcmds {
				fmt.Fprintf(&b, "complete -c %s -n '__fish_seen_subcommand_from %s' -a '%s'\n", bin, c.Name, sub)
			}
			for _, f := range c.Flags {
				flagName := strings.TrimPrefix(f.Name, "-")
				line := fmt.Sprintf("complete -c %s -n '__fish_seen_subcommand_from %s' -o '%s' -d '%s'", bin, c.Name, fishQuote(flagName), fishQuote(f.Desc))
				if len(f.Values) > 0 {
					line += fmt.Sprintf(" -xa '%s'", strings.Join(f.Values, " "))
				} else if f.Takes != "" {
					line += " -r"
				}
				b.WriteString(line + "\n")
			}
		}
	}
	return b.String()
}

func buildPowerShellCompletion() string {
	var cmdEntries strings.Builder
	for _, c := range cliCommandSpecs {
		fmt.Fprintf(&cmdEntries, "        @{ Name = '%s'; Desc = '%s' }\n", psQuote(c.Name), psQuote(c.Desc))
	}
	var subMap strings.Builder
	for _, c := range cliCommandSpecs {
		if len(c.Subcmds) == 0 && len(c.Flags) == 0 {
			continue
		}
		var vals []string
		for _, s := range c.Subcmds {
			vals = append(vals, "'"+psQuote(s)+"'")
		}
		for _, f := range c.Flags {
			if f.Takes != "" {
				vals = append(vals, "'"+psQuote(f.Name+"=")+"'")
			} else {
				vals = append(vals, "'"+psQuote(f.Name)+"'")
			}
		}
		fmt.Fprintf(&subMap, "        '%s' = @(%s)\n", psQuote(c.Name), strings.Join(vals, ", "))
	}
	var globalList []string
	for _, t := range allGlobalFlagTokens() {
		globalList = append(globalList, "'"+psQuote(t)+"'")
	}

	return fmt.Sprintf(`Register-ArgumentCompleter -Native -CommandName enpasscli,enpass-cli -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $commands = @(
%s    )
    $globals = @(%s)
    $subOptions = @{
%s    }

    $tokens = @($commandAst.CommandElements | ForEach-Object { $_.Extent.Text })
    $subcmd = $null
    for ($i = 1; $i -lt $tokens.Count; $i++) {
        $t = $tokens[$i]
        if ($t -eq $wordToComplete -and $i -eq ($tokens.Count - 1)) { break }
        if (-not $t.StartsWith('-')) {
            $subcmd = $t
            break
        }
    }

    if (-not $subcmd) {
        if ($wordToComplete.StartsWith('-')) {
            $globals | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterName', $_)
            }
            return
        }
        $commands | Where-Object { $_.Name -like "$wordToComplete*" } | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc)
        }
        return
    }

    $candidates = @()
    if ($subOptions.ContainsKey($subcmd)) { $candidates += $subOptions[$subcmd] }
    $candidates += $globals
    $candidates | Select-Object -Unique | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`, cmdEntries.String(), strings.Join(globalList, ", "), subMap.String())
}

func buildNushellCompletion() string {
	var b strings.Builder
	b.WriteString(`def "nu-complete enpasscli shells" [] { [ "bash" "zsh" "fish" "powershell" "nushell" ] }
def "nu-complete enpasscli env-shells" [] { [ "posix" "bash" "zsh" "fish" "powershell" ] }
def "nu-complete enpasscli algos" [] { [ "ed25519" "ecdsa" "rsa4096" "rsa2048" ] }
def "nu-complete enpasscli approvals" [] { [ "per-app" "per-request" "once" "never" ] }
def "nu-complete enpasscli unlocks" [] { [ "biometric" "keyring" "pin" "prompt" ] }
def "nu-complete enpasscli logs" [] { [ "trace" "debug" "info" "warn" "error" "fatal" "panic" ] }

export extern "enpasscli" [
    --config: path        # Path to unified config.toml
    --vault: string       # Vault path or configured name
    --keyfile: path       # Path to vault keyfile
    --json                # Output as JSON
    --nonInteractive      # Disable prompts
    --help                # Show help
]

`)
	for _, c := range cliCommandSpecs {
		fmt.Fprintf(&b, "export extern \"enpasscli %s\" [\n", c.Name)
		for _, f := range c.Flags {
			flagOpt := "--" + strings.TrimPrefix(f.Name, "-")
			switch f.Name {
			case "-shell":
				fmt.Fprintf(&b, "    %s: string@\"nu-complete enpasscli env-shells\" # %s\n", flagOpt, c.Desc)
			case "-algo":
				fmt.Fprintf(&b, "    %s: string@\"nu-complete enpasscli algos\" # %s\n", flagOpt, f.Desc)
			case "-approval":
				fmt.Fprintf(&b, "    %s: string@\"nu-complete enpasscli approvals\" # %s\n", flagOpt, f.Desc)
			case "-unlock":
				fmt.Fprintf(&b, "    %s: string@\"nu-complete enpasscli unlocks\" # %s\n", flagOpt, f.Desc)
			default:
				if f.Takes == "PATH" {
					fmt.Fprintf(&b, "    %s: path # %s\n", flagOpt, f.Desc)
				} else if f.Takes != "" {
					fmt.Fprintf(&b, "    %s: string # %s\n", flagOpt, f.Desc)
				} else {
					fmt.Fprintf(&b, "    %s # %s\n", flagOpt, f.Desc)
				}
			}
		}
		if len(c.Subcmds) > 0 && (c.Name == cmdCompletion || c.Name == cmdShellInit) {
			b.WriteString("    shell?: string@\"nu-complete enpasscli shells\"\n")
		} else {
			b.WriteString("    ...args: string\n")
		}
		b.WriteString("]\n\n")
	}
	return b.String()
}
