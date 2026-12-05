package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hazcod/enpass-cli/pkg/config"
	"github.com/sirupsen/logrus"
)

const (
	shellInitStartMarker = "# >>> enpasscli shell-init >>>"
	shellInitEndMarker   = "# <<< enpasscli shell-init <<<"
)

type shellInitOptions struct {
	SocketPath   string
	TargetOS     string
	NoSSHAgent   bool
	NoCompletion bool
	NoHelpers    bool
	Keybindings  bool
	BindUI       string
	BindSSHUI    string
}

func fishQuote(s string) string {
	return strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s)
}

func psQuote(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

func nuQuote(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(s)
}

func formatEnvAssignment(shellName, varName, value string) (string, error) {
	sh := strings.ToLower(strings.TrimSpace(shellName))
	switch sh {
	case "":
		return fmt.Sprintf("%s='%s'", varName, shellQuote(value)), nil
	case "posix", "sh", "bash", "zsh":
		return fmt.Sprintf("export %s='%s'", varName, shellQuote(value)), nil
	case "fish":
		return fmt.Sprintf("set -gx %s '%s'", varName, fishQuote(value)), nil
	case "powershell", "pwsh":
		return fmt.Sprintf("$env:%s = '%s'", varName, psQuote(value)), nil
	default:
		return "", fmt.Errorf("unsupported -shell %q (expected posix, bash, zsh, fish, or powershell)", shellName)
	}
}

func validateSafePathArg(label, s string) error {
	if strings.ContainsAny(s, "\r\n\x00") {
		return fmt.Errorf("invalid %s: must not contain control or newline characters", label)
	}
	return nil
}

func validateKeybindArg(label, s string) error {
	if s == "" {
		return fmt.Errorf("invalid %s: must not be empty", label)
	}
	if strings.ContainsAny(s, "\r\n\x00'\"`$;\\") {
		return fmt.Errorf("invalid %s %q: contains unsafe characters", label, s)
	}
	return nil
}

func detectCurrentShell() string {
	envShell := strings.ToLower(filepath.Base(strings.TrimSpace(os.Getenv("SHELL"))))
	switch {
	case strings.Contains(envShell, "zsh"):
		return "zsh"
	case strings.Contains(envShell, "bash"):
		return "bash"
	case strings.Contains(envShell, "fish"):
		return "fish"
	case strings.Contains(envShell, "pwsh"), strings.Contains(envShell, "powershell"):
		return "powershell"
	case strings.Contains(envShell, "nu"):
		return "nushell"
	case runtime.GOOS == "windows":
		return "powershell"
	default:
		return "zsh"
	}
}

func runShellInitCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdShellInit, flag.ExitOnError)
	socketFlag := fs.String("socket", "", "SSH agent socket path override.")
	noSSHAgent := fs.Bool("no-ssh-agent", false, "Omit SSH_AUTH_SOCK and service auto-probe setup.")
	noCompletion := fs.Bool("no-completion", false, "Omit tab completion setup.")
	noHelpers := fs.Bool("no-helpers", false, "Omit shell helper functions (enpass-env).")
	keybindings := fs.Bool("keybindings", false, "Enable interactive UI keybindings (Alt-P / Alt-S).")
	bindUI := fs.String("bind-ui", "alt-p", "Key sequence for launching `enpasscli ui`.")
	bindSSHUI := fs.String("bind-ssh-ui", "alt-s", "Key sequence for launching `enpasscli ssh-ui`.")
	install := fs.Bool("install", false, "Install fenced hook into shell RC file.")
	uninstall := fs.Bool("uninstall", false, "Remove fenced hook from shell RC file.")
	rcPath := fs.String("rc", "", "Explicit shell RC file path override for -install/-uninstall.")

	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse shell-init flags")
	}

	if *install && *uninstall {
		logger.Fatal("-install and -uninstall cannot be used together")
	}

	if fs.NArg() == 0 && !*install && !*uninstall {
		printShellInitUsage(detectCurrentShell())
		return
	}

	rawShell := detectCurrentShell()
	if fs.NArg() > 0 {
		rawShell = fs.Arg(0)
	}
	sh, err := normalizeShellName(rawShell)
	if err != nil {
		logger.WithError(err).Fatal("invalid shell")
	}

	sock := resolveAgentSocketForCLI(args, *socketFlag)
	opts := shellInitOptions{
		SocketPath:   sock,
		TargetOS:     runtime.GOOS,
		NoSSHAgent:   *noSSHAgent,
		NoCompletion: *noCompletion,
		NoHelpers:    *noHelpers,
		Keybindings:  *keybindings,
		BindUI:       strings.TrimSpace(*bindUI),
		BindSSHUI:    strings.TrimSpace(*bindSSHUI),
	}

	if *uninstall {
		home, herr := os.UserHomeDir()
		if herr != nil {
			logger.WithError(herr).Fatal("could not determine home directory")
		}
		targetRC := config.ExpandPath(*rcPath)
		if targetRC == "" {
			targetRC = defaultShellRCPath(sh, home, runtime.GOOS)
		}
		removed, uerr := uninstallShellInit(sh, targetRC, home)
		if uerr != nil {
			logger.WithError(uerr).Fatal("could not uninstall shell integration")
		}
		if removed {
			fmt.Printf("Removed enpasscli shell-init block from %s\n", targetRC)
		} else {
			fmt.Printf("No enpasscli shell-init block found in %s\n", targetRC)
		}
		return
	}

	if *install {
		if err := validateSafePathArg("socket path", opts.SocketPath); err != nil {
			logger.WithError(err).Fatal("invalid option")
		}
		home, herr := os.UserHomeDir()
		if herr != nil {
			logger.WithError(herr).Fatal("could not determine home directory")
		}
		targetRC := config.ExpandPath(*rcPath)
		if targetRC == "" {
			targetRC = defaultShellRCPath(sh, home, runtime.GOOS)
		}
		hookFlags := buildEvalInvocationFlags(opts, *socketFlag)
		if err := installShellInit(sh, targetRC, home, opts, hookFlags); err != nil {
			logger.WithError(err).Fatal("could not install shell integration")
		}
		fmt.Printf("Installed enpasscli shell integration for %s in %s\n", sh, targetRC)
		return
	}

	script, err := generateShellInitScript(sh, opts)
	if err != nil {
		logger.WithError(err).Fatal("could not generate shell-init script")
	}
	fmt.Print(script)
}

func buildEvalInvocationFlags(opts shellInitOptions, explicitSocket string) string {
	var flags []string
	if explicitSocket != "" {
		flags = append(flags, "-socket='"+shellQuote(explicitSocket)+"'")
	}
	if opts.NoSSHAgent {
		flags = append(flags, "-no-ssh-agent")
	}
	if opts.NoCompletion {
		flags = append(flags, "-no-completion")
	}
	if opts.NoHelpers {
		flags = append(flags, "-no-helpers")
	}
	if opts.Keybindings {
		flags = append(flags, "-keybindings")
		if opts.BindUI != "" && opts.BindUI != "alt-p" {
			flags = append(flags, "-bind-ui='"+shellQuote(opts.BindUI)+"'")
		}
		if opts.BindSSHUI != "" && opts.BindSSHUI != "alt-s" {
			flags = append(flags, "-bind-ssh-ui='"+shellQuote(opts.BindSSHUI)+"'")
		}
	}
	if len(flags) == 0 {
		return ""
	}
	return " " + strings.Join(flags, " ")
}

func printShellInitUsage(detected string) {
	fmt.Printf("enpasscli shell-init (detected shell: %s)\n\n", detected)
	fmt.Println("Add one line to your shell configuration (or pass -install to write automatically):")
	fmt.Println()
	fmt.Println("  bash (~/.bashrc):        eval \"$(enpasscli shell-init bash)\"")
	fmt.Println("  zsh  (~/.zshrc):         eval \"$(enpasscli shell-init zsh)\"")
	fmt.Println("  fish (config.fish):      enpasscli shell-init fish | source")
	fmt.Println("  pwsh ($PROFILE):         Invoke-Expression (& enpasscli shell-init powershell | Out-String)")
	fmt.Println("  nu   (config.nu):        enpasscli shell-init nushell | save -f ~/.cache/enpass-cli/init.nu")
	fmt.Println()
	fmt.Println("Flags: -install, -uninstall, -rc=PATH, -socket=PATH, -keybindings, -no-ssh-agent, -no-completion, -no-helpers")
}

func defaultShellRCPath(sh, home, goos string) string {
	xdgCfg := os.Getenv("XDG_CONFIG_HOME")
	if xdgCfg == "" {
		xdgCfg = filepath.Join(home, ".config")
	}
	switch sh {
	case "zsh":
		return filepath.Join(home, ".zshrc")
	case "bash":
		bashrc := filepath.Join(home, ".bashrc")
		if goos == "darwin" {
			if _, err := os.Stat(bashrc); os.IsNotExist(err) {
				bp := filepath.Join(home, ".bash_profile")
				if _, berr := os.Stat(bp); berr == nil {
					return bp
				}
			}
		}
		return bashrc
	case "fish":
		return filepath.Join(xdgCfg, "fish", "config.fish")
	case "powershell":
		if goos == "windows" {
			return filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
		}
		return filepath.Join(xdgCfg, "powershell", "Microsoft.PowerShell_profile.ps1")
	case "nushell":
		return filepath.Join(xdgCfg, "nushell", "config.nu")
	default:
		return filepath.Join(home, ".zshrc")
	}
}

func nushellInitCachePath(home string) string {
	xdgCache := os.Getenv("XDG_CACHE_HOME")
	if xdgCache == "" {
		xdgCache = filepath.Join(home, ".cache")
	}
	return filepath.Join(xdgCache, "enpass-cli", "init.nu")
}

func buildHookBlock(sh, home, hookFlags string) (string, error) {
	switch sh {
	case "bash", "zsh":
		return fmt.Sprintf("eval \"$(enpasscli shell-init %s%s)\"", sh, hookFlags), nil
	case "fish":
		return fmt.Sprintf("enpasscli shell-init fish%s | source", hookFlags), nil
	case "powershell":
		return fmt.Sprintf("if (Get-Command enpasscli -ErrorAction SilentlyContinue) { (& enpasscli shell-init powershell%s) -join \"`n\" | Invoke-Expression }", hookFlags), nil
	case "nushell":
		cachePath := nushellInitCachePath(home)
		if err := validateSafePathArg("nushell cache path", cachePath); err != nil {
			return "", err
		}
		return fmt.Sprintf("source \"%s\"", nuQuote(cachePath)), nil
	default:
		return "", fmt.Errorf("unsupported shell %q", sh)
	}
}

func installShellInit(sh, rcPath, home string, opts shellInitOptions, hookFlags string) error {
	if sh == "nushell" {
		script, err := generateShellInitScript(sh, opts)
		if err != nil {
			return err
		}
		cachePath := nushellInitCachePath(home)
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o700); err != nil {
			return err
		}
		if err := writeFileAtomic(cachePath, []byte(script), 0o600); err != nil {
			return err
		}
	}

	snippet, err := buildHookBlock(sh, home, hookFlags)
	if err != nil {
		return err
	}
	fenced := shellInitStartMarker + "\n" + snippet + "\n" + shellInitEndMarker

	if err := os.MkdirAll(filepath.Dir(rcPath), 0o700); err != nil {
		return err
	}

	mode := os.FileMode(0o644)
	if info, err := os.Stat(rcPath); err == nil {
		mode = info.Mode().Perm()
	}

	raw, err := os.ReadFile(rcPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	updated := upsertFencedBlock(string(raw), fenced)
	return writeFileAtomic(rcPath, []byte(updated), mode)
}

func uninstallShellInit(sh, rcPath, home string) (bool, error) {
	if sh == "nushell" {
		_ = os.Remove(nushellInitCachePath(home))
	}
	raw, err := os.ReadFile(rcPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	updated, removed := removeFencedBlock(string(raw))
	if !removed {
		return false, nil
	}
	mode := os.FileMode(0o644)
	if info, err := os.Stat(rcPath); err == nil {
		mode = info.Mode().Perm()
	}
	return true, writeFileAtomic(rcPath, []byte(updated), mode)
}

func upsertFencedBlock(content, fenced string) string {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	startIdx := strings.Index(normalized, shellInitStartMarker)
	endIdx := strings.Index(normalized, shellInitEndMarker)
	if startIdx >= 0 && endIdx > startIdx {
		afterEnd := endIdx + len(shellInitEndMarker)
		if afterEnd < len(normalized) && normalized[afterEnd] == '\n' {
			afterEnd++
		}
		prefix := normalized[:startIdx]
		suffix := normalized[afterEnd:]
		res := prefix + fenced + "\n" + suffix
		return res
	}
	if strings.TrimSpace(normalized) == "" {
		return fenced + "\n"
	}
	if !strings.HasSuffix(normalized, "\n") {
		normalized += "\n"
	}
	return normalized + "\n" + fenced + "\n"
}

func removeFencedBlock(content string) (string, bool) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	startIdx := strings.Index(normalized, shellInitStartMarker)
	endIdx := strings.Index(normalized, shellInitEndMarker)
	if startIdx < 0 || endIdx <= startIdx {
		return content, false
	}
	afterEnd := endIdx + len(shellInitEndMarker)
	if afterEnd < len(normalized) && normalized[afterEnd] == '\n' {
		afterEnd++
	}
	prefix := strings.TrimRight(normalized[:startIdx], "\n")
	suffix := strings.TrimLeft(normalized[afterEnd:], "\n")
	switch {
	case prefix == "" && suffix == "":
		return "", true
	case prefix == "":
		return suffix, true
	case suffix == "":
		return prefix + "\n", true
	default:
		return prefix + "\n\n" + suffix, true
	}
}

func parsePOSIXKeySeq(seq string) string {
	switch strings.ToLower(strings.TrimSpace(seq)) {
	case "alt-p":
		return `\ep`
	case "alt-s":
		return `\es`
	default:
		if strings.HasPrefix(strings.ToLower(seq), "alt-") && len(seq) == 5 {
			return `\e` + strings.ToLower(seq[4:5])
		}
		if strings.HasPrefix(strings.ToLower(seq), "ctrl-") && len(seq) == 6 {
			return `\C-` + strings.ToLower(seq[5:6])
		}
		return seq
	}
}

func parsePSKeyChord(seq string) string {
	switch strings.ToLower(strings.TrimSpace(seq)) {
	case "alt-p":
		return "Alt+p"
	case "alt-s":
		return "Alt+s"
	default:
		if strings.HasPrefix(strings.ToLower(seq), "alt-") && len(seq) == 5 {
			return "Alt+" + strings.ToLower(seq[4:5])
		}
		if strings.HasPrefix(strings.ToLower(seq), "ctrl-") && len(seq) == 6 {
			return "Ctrl+" + strings.ToLower(seq[5:6])
		}
		return seq
	}
}

func generateShellInitScript(rawShell string, opts shellInitOptions) (string, error) {
	sh, err := normalizeShellName(rawShell)
	if err != nil {
		return "", err
	}
	if err := validateSafePathArg("socket path", opts.SocketPath); err != nil {
		return "", err
	}
	if opts.Keybindings {
		if err := validateKeybindArg("bind-ui", opts.BindUI); err != nil {
			return "", err
		}
		if err := validateKeybindArg("bind-ssh-ui", opts.BindSSHUI); err != nil {
			return "", err
		}
	}

	var b strings.Builder
	b.WriteString("# enpasscli shell-init (" + sh + ")\n")

	if !opts.NoSSHAgent && opts.SocketPath != "" && opts.TargetOS != "windows" {
		b.WriteString(renderSSHAgentInitBlock(sh, opts.SocketPath, opts.TargetOS))
	}

	if !opts.NoHelpers {
		b.WriteString(renderHelperFunctionsBlock(sh))
	}

	if opts.Keybindings {
		b.WriteString(renderKeybindingsBlock(sh, opts.BindUI, opts.BindSSHUI))
	}

	if !opts.NoCompletion {
		comp, err := generateCompletionScript(sh)
		if err != nil {
			return "", err
		}
		b.WriteString("\n" + comp)
		if sh == "zsh" {
			b.WriteString(`_enpasscli_ensure_compdef() {
    if (( $+functions[compdef] )) && [[ "${_comps[enpasscli]:-}" != "_enpasscli" ]]; then
        compdef _enpasscli enpasscli enpass-cli
    fi
}
autoload -Uz add-zsh-hook
add-zsh-hook precmd _enpasscli_ensure_compdef
`)
		}
	}

	return b.String(), nil
}

func renderSSHAgentInitBlock(sh, sock, targetOS string) string {
	switch sh {
	case "bash", "zsh":
		qSock := shellQuote(sock)
		var extra string
		if targetOS == "darwin" {
			if sh == "zsh" {
				extra = `elif [[ -f "$HOME/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist" ]]; then
    { launchctl kickstart -k "gui/$(id -u)/com.enpass-cli.ssh-agent" 2>/dev/null || launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist" 2>/dev/null; } >/dev/null 2>&1 &!
`
			} else {
				extra = `elif [ -f "$HOME/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist" ]; then
    { launchctl kickstart -k "gui/$(id -u)/com.enpass-cli.ssh-agent" 2>/dev/null || launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist" 2>/dev/null; } >/dev/null 2>&1 &
`
			}
		}
		return fmt.Sprintf(`_enpass_sock='%s'
if [ -S "$_enpass_sock" ]; then
    export SSH_AUTH_SOCK="$_enpass_sock"
%sfi
unset _enpass_sock
`, qSock, extra)

	case "fish":
		qSock := fishQuote(sock)
		var extra string
		if targetOS == "darwin" {
			extra = `else if test -f "$HOME/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist"
    begin; launchctl kickstart -k "gui/"(id -u)"/com.enpass-cli.ssh-agent" >/dev/null 2>&1; or launchctl bootstrap "gui/"(id -u) "$HOME/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist" >/dev/null 2>&1; end &
`
		}
		return fmt.Sprintf(`set -l _enpass_sock '%s'
if test -S "$_enpass_sock"
    set -gx SSH_AUTH_SOCK "$_enpass_sock"
%send
`, qSock, extra)

	case "powershell":
		qSock := psQuote(sock)
		return fmt.Sprintf(`$_enpassSock = '%s'
if (($IsMacOS -or $IsLinux) -and (Test-Path -LiteralPath $_enpassSock)) {
    $env:SSH_AUTH_SOCK = $_enpassSock
}
Remove-Variable _enpassSock -ErrorAction SilentlyContinue
`, qSock)

	case "nushell":
		qSock := nuQuote(sock)
		return fmt.Sprintf(`if ($nu.os-info.name != "windows") and ("%s" | path exists) {
    $env.SSH_AUTH_SOCK = "%s"
}
`, qSock, qSock)
	default:
		return ""
	}
}

func renderHelperFunctionsBlock(sh string) string {
	switch sh {
	case "bash", "zsh":
		return `enpass-env() {
    if [ "$#" -eq 0 ]; then
        printf 'usage: enpass-env VAR=FILTER [VAR2=FILTER2 ...]\n' >&2
        return 2
    fi
    local _enp_out
    _enp_out="$(enpasscli env -shell=posix "$@")" || return $?
    eval "$_enp_out"
}
`
	case "fish":
		return `function enpass-env --description 'Export Enpass vault entries into the current fish session'
    if test (count $argv) -eq 0
        echo 'usage: enpass-env VAR=FILTER [VAR2=FILTER2 ...]' >&2
        return 2
    end
    set -l _enp_out (enpasscli env -shell=fish $argv)
    or return $status
    string collect -- $_enp_out | source
end
`
	case "powershell":
		return `function enpass-env {
    if ($args.Count -eq 0) {
        Write-Error 'usage: enpass-env VAR=FILTER [VAR2=FILTER2 ...]'
        return
    }
    $out = & enpasscli env -shell=powershell @args
    if ($LASTEXITCODE -ne 0) { return }
    ($out -join "` + "`n" + `") | Invoke-Expression
}
`
	case "nushell":
		return `def --env enpass-env [...args: string] {
    if ($args | is-empty) {
        error make { msg: "usage: enpass-env VAR=FILTER [VAR2=FILTER2 ...]" }
    }
    enpasscli -json env ...$args | from json | load-env
}
`
	default:
		return ""
	}
}

func renderKeybindingsBlock(sh, bindUI, bindSSHUI string) string {
	switch sh {
	case "bash":
		return fmt.Sprintf(`if [[ $- == *i* ]]; then
    bind -x '"%s": enpasscli ui'
    bind -x '"%s": enpasscli ssh-ui'
fi
`, parsePOSIXKeySeq(bindUI), parsePOSIXKeySeq(bindSSHUI))

	case "zsh":
		return fmt.Sprintf(`if [[ -o interactive ]]; then
    _enpasscli_ui_widget() { enpasscli ui </dev/tty; zle reset-prompt; }
    _enpasscli_ssh_ui_widget() { enpasscli ssh-ui </dev/tty; zle reset-prompt; }
    zle -N _enpasscli_ui_widget
    zle -N _enpasscli_ssh_ui_widget
    bindkey '%s' _enpasscli_ui_widget
    bindkey '%s' _enpasscli_ssh_ui_widget
fi
`, parsePOSIXKeySeq(bindUI), parsePOSIXKeySeq(bindSSHUI))

	case "fish":
		return fmt.Sprintf(`if status is-interactive
    bind '%s' 'enpasscli ui; commandline -f repaint'
    bind '%s' 'enpasscli ssh-ui; commandline -f repaint'
end
`, parsePOSIXKeySeq(bindUI), parsePOSIXKeySeq(bindSSHUI))

	case "powershell":
		return fmt.Sprintf(`if (Get-Command Set-PSReadLineKeyHandler -ErrorAction SilentlyContinue) {
    Set-PSReadLineKeyHandler -Chord '%s' -ScriptBlock { enpasscli ui }
    Set-PSReadLineKeyHandler -Chord '%s' -ScriptBlock { enpasscli ssh-ui }
}
`, parsePSKeyChord(bindUI), parsePSKeyChord(bindSSHUI))

	case "nushell":
		uiKey := strings.TrimPrefix(strings.ToLower(bindUI), "alt-")
		sshKey := strings.TrimPrefix(strings.ToLower(bindSSHUI), "alt-")
		return fmt.Sprintf(`$env.config.keybindings = ($env.config.keybindings | default [] | append [
    { name: enpasscli_ui modifier: alt keycode: "char_%s" mode: [emacs vi_normal vi_insert] event: { send: executehostcommand cmd: "enpasscli ui" } }
    { name: enpasscli_ssh_ui modifier: alt keycode: "char_%s" mode: [emacs vi_normal vi_insert] event: { send: executehostcommand cmd: "enpasscli ssh-ui" } }
])
`, nuQuote(uiKey), nuQuote(sshKey))

	default:
		return ""
	}
}
