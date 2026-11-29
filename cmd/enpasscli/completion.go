package main

import (
	"fmt"
	"strings"

	"github.com/sirupsen/logrus"
)

func runCompletionCommand(logger *logrus.Logger, args *Args) {
	if len(args.filters) == 0 {
		logger.Fatal("completion requires a shell argument: bash, zsh, fish, or powershell")
	}

	allCmds := []string{
		cmdInit, cmdList, cmdShow, cmdCopy, cmdPass, cmdTOTP, cmdEnv, cmdUI,
		cmdCreate, cmdEdit, cmdTrash, cmdRestore, cmdDelete, cmdGenerate,
		cmdRead, cmdRun, cmdInject, cmdAttach,
		cmdUnlock, cmdLock, cmdStatus,
		cmdSSHAgent, cmdSSHImport, cmdSSHKeygen, cmdSSHPub, cmdSSHSign,
		cmdSSHSetup, cmdSSHSyncConfig, cmdSSHGitSetup, cmdSSHStatus, cmdSSHLock, cmdSSHReload, cmdSSHDoctor,
		cmdCompletion, cmdDryRun, cmdVersion, cmdHelp,
	}
	cmdListStr := strings.Join(allCmds, " ")

	switch strings.ToLower(strings.TrimSpace(args.filters[0])) {
	case "bash":
		fmt.Printf(`_enpasscli_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local cmds="%s"
    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
        return 0
    fi
}
complete -F _enpasscli_completions enpasscli
complete -F _enpasscli_completions enpass-cli
`, cmdListStr)

	case "zsh":
		fmt.Printf(`#compdef enpasscli enpass-cli
_enpasscli() {
    local -a commands
    commands=(
%s    )
    _describe 'command' commands
}
compdef _enpasscli enpasscli enpass-cli
`, formatZshCmds(allCmds))

	case "fish":
		for _, c := range allCmds {
			fmt.Printf("complete -c enpasscli -f -n '__fish_use_subcommand' -a '%s'\n", c)
			fmt.Printf("complete -c enpass-cli -f -n '__fish_use_subcommand' -a '%s'\n", c)
		}

	case "powershell", "pwsh":
		quoted := make([]string, len(allCmds))
		for i, c := range allCmds {
			quoted[i] = "'" + c + "'"
		}
		fmt.Printf(`Register-ArgumentCompleter -Native -CommandName enpasscli,enpass-cli -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    @(%s) | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`, strings.Join(quoted, ", "))

	default:
		logger.Fatalf("unsupported shell %q (expected bash, zsh, fish, or powershell)", args.filters[0])
	}
}

func formatZshCmds(cmds []string) string {
	var b strings.Builder
	for _, c := range cmds {
		fmt.Fprintf(&b, "        '%s'\n", c)
	}
	return b.String()
}
