package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestShellInitAndCompletion_AllShells(t *testing.T) {
	shells := []string{"bash", "zsh", "fish", "powershell", "pwsh", "nushell", "nu"}
	for _, sh := range shells {
		comp, err := generateCompletionScript(sh)
		if err != nil {
			t.Fatalf("generateCompletionScript(%q): %v", sh, err)
		}
		if len(comp) < 100 || !strings.Contains(comp, "enpasscli") {
			t.Fatalf("unexpected short completion output for %q:\n%s", sh, comp)
		}

		script, err := generateShellInitScript(sh, shellInitOptions{
			SocketPath: "/tmp/enpass-test/agent.sock",
			TargetOS:   "darwin",
		})
		if err != nil {
			t.Fatalf("generateShellInitScript(%q): %v", sh, err)
		}
		if !strings.Contains(script, "SSH_AUTH_SOCK") || !strings.Contains(script, "enpass-env") {
			t.Fatalf("missing SSH_AUTH_SOCK or enpass-env in %q script:\n%s", sh, script)
		}
	}

	// Flag toggles: no-ssh-agent, no-completion, no-helpers, keybindings.
	minimal, err := generateShellInitScript("zsh", shellInitOptions{
		SocketPath:   "/tmp/x.sock",
		TargetOS:     "linux",
		NoSSHAgent:   true,
		NoCompletion: true,
		NoHelpers:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(minimal, "SSH_AUTH_SOCK") || strings.Contains(minimal, "enpass-env") || strings.Contains(minimal, "compdef") {
		t.Fatalf("expected minimal script to omit disabled sections:\n%s", minimal)
	}

	kb, err := generateShellInitScript("zsh", shellInitOptions{
		SocketPath:  "/tmp/x.sock",
		TargetOS:    "linux",
		Keybindings: true,
		BindUI:      "alt-p",
		BindSSHUI:   "alt-s",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(kb, "bindkey") || !strings.Contains(kb, "_enpasscli_ui_widget") {
		t.Fatalf("expected zle keybinding widgets:\n%s", kb)
	}
}

func TestShellInit_ValidationRejectsUnsafeInputs(t *testing.T) {
	if _, err := generateShellInitScript("invalid-shell", shellInitOptions{}); err == nil {
		t.Fatal("expected unsupported shell error")
	}
	if _, err := generateShellInitScript("bash", shellInitOptions{SocketPath: "/tmp/bad\nsock"}); err == nil {
		t.Fatal("expected newline in socket path to fail")
	}
	if _, err := generateShellInitScript("bash", shellInitOptions{
		SocketPath:  "/tmp/ok.sock",
		Keybindings: true,
		BindUI:      "x';touch /tmp/pwn;'",
		BindSSHUI:   "alt-s",
	}); err == nil {
		t.Fatal("expected unsafe bind-ui sequence to fail")
	}
	if _, err := formatEnvAssignment("ksh", "A", "B"); err == nil {
		t.Fatal("expected invalid env -shell to fail")
	}
}

func TestFormatEnvAssignment_Quoting(t *testing.T) {
	val := `pa'ss$HOME\"w\d`
	cases := []struct {
		shell string
		want  string
	}{
		{"", `SECRET='pa'\''ss$HOME\"w\d'`},
		{"posix", `export SECRET='pa'\''ss$HOME\"w\d'`},
		{"bash", `export SECRET='pa'\''ss$HOME\"w\d'`},
		{"zsh", `export SECRET='pa'\''ss$HOME\"w\d'`},
		{"fish", `set -gx SECRET 'pa\'ss$HOME\\"w\\d'`},
		{"powershell", `$env:SECRET = 'pa''ss$HOME\"w\d'`},
	}
	for _, tc := range cases {
		got, err := formatEnvAssignment(tc.shell, "SECRET", val)
		if err != nil {
			t.Fatalf("formatEnvAssignment(%q): %v", tc.shell, err)
		}
		if got != tc.want {
			t.Errorf("formatEnvAssignment(%q):\n got: %s\nwant: %s", tc.shell, got, tc.want)
		}
	}
}

func TestShellInit_SyntaxCheckAndLiveExecution_BashZsh(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell execution test")
	}

	bin := buildCLIBinary(t)
	tmp := t.TempDir()
	vaultDir := filepath.Join(tmp, "vault")
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	copyVaultDir(t, filepath.Join("..", "..", "test"), vaultDir)

	env := append(baseEnvWithoutMasterPW(tmp, filepath.Join(shortSocketTempDir(t), "s.sock")),
		"MASTERPW="+integrationVaultPassword,
		"ENPASS_VAULT="+vaultDir,
		"PATH="+filepath.Dir(bin)+":"+os.Getenv("PATH"),
	)

	// Create a secret containing single quote, $literal, space, and backslash.
	secretVal := `p'a$HOME\s w`
	if _, stderr, err := runCLIWithEnv(t, bin, env,
		"-vault="+vaultDir, "create", "-title=ShellSecret", "-login=u", "-password="+secretVal,
	); err != nil {
		t.Fatalf("create failed: %v\n%s", err, stderr)
	}

	// Listen on a real Unix socket (even with space + apostrophe in path name!).
	sockDir, err := os.MkdirTemp("/tmp", "ep sh'-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	missingSock := filepath.Join(sockDir, "missing.sock")

	for _, sh := range []string{"bash", "zsh"} {
		shPath, err := exec.LookPath(sh)
		if err != nil {
			t.Skipf("%s not installed", sh)
			continue
		}

		// 1. Syntax check default shell-init, keybindings shell-init, and completion.
		for _, extraArgs := range [][]string{
			{"shell-init", sh, "-socket=" + sockPath},
			{"shell-init", sh, "-socket=" + sockPath, "-keybindings"},
			{"completion", sh},
		} {
			out, stderr, err := runCLIWithEnv(t, bin, env, extraArgs...)
			if err != nil {
				t.Fatalf("%v failed: %v\n%s", extraArgs, err, stderr)
			}
			syntaxCmd := exec.Command(shPath, "-n")
			syntaxCmd.Stdin = strings.NewReader(out)
			if sOut, sErr := syntaxCmd.CombinedOutput(); sErr != nil {
				t.Fatalf("%s -n failed on %v: %v\n%s\nScript:\n%s", sh, extraArgs, sErr, string(sOut), out)
			}
		}

		// 2. Runtime test: exports live socket, skips missing socket, and enpass-env sets exact secret!
		evalCmd := fmt.Sprintf(`
eval "$(enpasscli shell-init %s -socket=%q -no-completion)"
printf "SOCK=[%%s]\n" "$SSH_AUTH_SOCK"
unset SSH_AUTH_SOCK
eval "$(enpasscli shell-init %s -socket=%q -no-completion -no-helpers)"
printf "MISSING=[%%s]\n" "${SSH_AUTH_SOCK:-}"
enpass-env MY_KEY=ShellSecret
printf "SECRET=[%%s]\n" "$MY_KEY"
`, sh, sockPath, sh, missingSock)

		cmd := exec.Command(shPath, "-c", evalCmd)
		cmd.Env = env
		outBytes, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s runtime execution failed: %v\n%s", sh, err, string(outBytes))
		}
		outStr := string(outBytes)
		if !strings.Contains(outStr, "SOCK=["+sockPath+"]") {
			t.Errorf("%s failed to export live SSH_AUTH_SOCK:\n%s", sh, outStr)
		}
		if !strings.Contains(outStr, "MISSING=[]") {
			t.Errorf("%s unexpectedly exported missing socket:\n%s", sh, outStr)
		}
		if !strings.Contains(outStr, "SECRET=["+secretVal+"]") {
			t.Errorf("%s enpass-env failed to preserve secret characters:\n%s", sh, outStr)
		}
	}

	// Verify -shell=fish and -shell=powershell end-to-end against real CLI binary.
	fishOut, stderr, err := runCLIWithEnv(t, bin, env, "env", "-shell=fish", "MY_KEY=ShellSecret")
	if err != nil {
		t.Fatalf("env -shell=fish failed: %v\n%s", err, stderr)
	}
	if strings.TrimSpace(fishOut) != `set -gx MY_KEY 'p\'a$HOME\\s w'` {
		t.Fatalf("unexpected fish env output: %q", fishOut)
	}
}

func TestShellInit_InstallAndUninstall_AllShells(t *testing.T) {
	bin := buildCLIBinary(t)

	cases := []struct {
		shell  string
		rcRel  string
		expect string
	}{
		{"bash", ".bashrc", `eval "$(enpasscli shell-init bash -keybindings)"`},
		{"zsh", ".zshrc", `eval "$(enpasscli shell-init zsh -keybindings)"`},
		{"fish", filepath.Join(".config", "fish", "config.fish"), `enpasscli shell-init fish -keybindings | source`},
		{"powershell", filepath.Join(".config", "powershell", "Profile.ps1"), `enpasscli shell-init powershell -keybindings`},
		{"nushell", filepath.Join(".config", "nushell", "config.nu"), `init.nu`},
	}

	for _, tc := range cases {
		t.Run(tc.shell, func(t *testing.T) {
			tmp := t.TempDir()
			home := filepath.Join(tmp, "home")
			rcPath := filepath.Join(home, tc.rcRel)
			if err := os.MkdirAll(filepath.Dir(rcPath), 0o700); err != nil {
				t.Fatal(err)
			}
			initial := "# user top comment\nexport FOO=bar\n"
			if err := os.WriteFile(rcPath, []byte(initial), 0o600); err != nil {
				t.Fatal(err)
			}

			env := append(baseEnvWithoutMasterPW(home, filepath.Join(tmp, "s.sock")),
				"XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
				"XDG_CACHE_HOME="+filepath.Join(home, ".cache"),
			)

			// Install twice -> strictly idempotent (1 start marker, user content preserved).
			for i := 0; i < 2; i++ {
				if _, stderr, err := runCLIWithEnv(t, bin, env,
					"shell-init", tc.shell, "-install", "-rc="+rcPath, "-keybindings",
				); err != nil {
					t.Fatalf("install #%d failed: %v\n%s", i+1, err, stderr)
				}
			}

			installedBytes, err := os.ReadFile(rcPath)
			if err != nil {
				t.Fatal(err)
			}
			installed := string(installedBytes)
			if cnt := strings.Count(installed, shellInitStartMarker); cnt != 1 {
				t.Fatalf("expected 1 start marker, got %d:\n%s", cnt, installed)
			}
			if !strings.Contains(installed, initial) || !strings.Contains(installed, tc.expect) {
				t.Fatalf("installed RC missing user lines or hook %q:\n%s", tc.expect, installed)
			}

			// Nushell should also write the 0600 cache init.nu script.
			if tc.shell == "nushell" {
				cacheFile := filepath.Join(home, ".cache", "enpass-cli", "init.nu")
				info, err := os.Stat(cacheFile)
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("expected 0600 nushell cache init.nu, err=%v info=%v", err, info)
				}
			}

			// Uninstall removes marker block and preserves original user lines cleanly.
			if _, stderr, err := runCLIWithEnv(t, bin, env,
				"shell-init", tc.shell, "-uninstall", "-rc="+rcPath,
			); err != nil {
				t.Fatalf("uninstall failed: %v\n%s", err, stderr)
			}
			afterBytes, err := os.ReadFile(rcPath)
			if err != nil {
				t.Fatal(err)
			}
			after := string(afterBytes)
			if strings.Contains(after, shellInitStartMarker) || strings.Contains(after, shellInitEndMarker) {
				t.Fatalf("markers left behind after uninstall:\n%s", after)
			}
			if strings.TrimSpace(after) != strings.TrimSpace(initial) {
				t.Fatalf("user content altered after uninstall:\n got: %q\nwant: %q", after, initial)
			}
		})
	}
}

func TestZshCompletion_AutoloadAndLateCompinit(t *testing.T) {
	zshComp, err := generateCompletionScript("zsh")
	if err != nil {
		t.Fatalf("generateCompletionScript(zsh): %v", err)
	}

	required := []string{
		"local context state state_descr line",
		"typeset -A opt_args",
		`\[\:port\]`,
		":_files",
		"${funcstack[1]:-}",
	}
	for _, want := range required {
		if !strings.Contains(zshComp, want) {
			t.Errorf("zsh completion missing %q", want)
		}
	}
	if strings.Contains(zshComp, "_arguments -s") {
		t.Error("zsh completion should not use _arguments -s with multi-character single-dash Go flags")
	}

	if runtime.GOOS == "windows" {
		t.Skip("zsh runtime test skipped on windows")
	}
	zshPath, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not installed")
	}

	tmp := t.TempDir()
	compFile := filepath.Join(tmp, "_enpasscli")
	if err := os.WriteFile(compFile, []byte(zshComp), 0o600); err != nil {
		t.Fatal(err)
	}

	// Test 1: fpath autoload with setopt nounset enabled.
	autoloadCmd := fmt.Sprintf(`
set -u
fpath=(%q $fpath)
autoload -Uz compinit
compinit -u -d %q
printf "C1=[%%s]\nC2=[%%s]\n" "${_comps[enpasscli]:-}" "${_comps[enpass-cli]:-}"
`, tmp, filepath.Join(tmp, "zcompdump"))
	out1, err := exec.Command(zshPath, "-f", "-c", autoloadCmd).CombinedOutput()
	if err != nil {
		t.Fatalf("zsh fpath autoload failed: %v\n%s", err, string(out1))
	}
	if !strings.Contains(string(out1), "C1=[_enpasscli]") || !strings.Contains(string(out1), "C2=[_enpasscli]") {
		t.Fatalf("unexpected fpath autoload registrations:\n%s", string(out1))
	}

	// Test 2: eval + late compinit recovery via _enpasscli_ensure_compdef.
	initScript, err := generateShellInitScript("zsh", shellInitOptions{
		SocketPath: "/tmp/enpass-test.sock",
		TargetOS:   runtime.GOOS,
		NoSSHAgent: true,
		NoHelpers:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	initFile := filepath.Join(tmp, "init.zsh")
	if err := os.WriteFile(initFile, []byte(initScript), 0o600); err != nil {
		t.Fatal(err)
	}

	lateCmd := fmt.Sprintf(`
source %q
autoload -Uz compinit
compinit -u -d %q
_enpasscli_ensure_compdef
printf "L1=[%%s]\nL2=[%%s]\n" "${_comps[enpasscli]:-}" "${_comps[enpass-cli]:-}"
`, initFile, filepath.Join(tmp, "zcompdump2"))
	out2, err := exec.Command(zshPath, "-f", "-c", lateCmd).CombinedOutput()
	if err != nil {
		t.Fatalf("zsh late-compinit recovery failed: %v\n%s", err, string(out2))
	}
	if !strings.Contains(string(out2), "L1=[_enpasscli]") || !strings.Contains(string(out2), "L2=[_enpasscli]") {
		t.Fatalf("unexpected late-compinit registrations:\n%s", string(out2))
	}
}

