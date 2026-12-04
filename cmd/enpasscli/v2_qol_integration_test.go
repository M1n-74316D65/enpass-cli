package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/daemon"
)

func TestNormalizeCLIArgs(t *testing.T) {
	makeFS := func() *flag.FlagSet {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.String("vault", "", "")
		fs.String("config", "", "")
		fs.String("title", "", "")
		fs.String("login", "", "")
		fs.Bool("detailed", false, "")
		fs.Bool("generate", false, "")
		fs.Bool("json", false, "")
		return fs
	}

	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "flags before command unchanged",
			in:   []string{"-vault", "/tmp/v", "-json", "list", "github"},
			want: []string{"-vault", "/tmp/v", "-json", "list", "github"},
		},
		{
			name: "global flags after classic command hoisted",
			in:   []string{"create", "-title=MyApp", "-login", "alice", "-generate"},
			want: []string{"-title=MyApp", "-login", "alice", "-generate", "create"},
		},
		{
			name: "mixed global flags before and after list",
			in:   []string{"-config=/tmp/c.toml", "list", "github", "-detailed", "-json"},
			want: []string{"-config=/tmp/c.toml", "-detailed", "-json", "list", "github"},
		},
		{
			name: "subcommand-owned flags preserved verbatim for run",
			in:   []string{"-config=/tmp/c.toml", "run", "--env-file", ".env", "--", "sh", "-c", "echo hi"},
			want: []string{"-config=/tmp/c.toml", "run", "--env-file", ".env", "--", "sh", "-c", "echo hi"},
		},
		{
			name: "subcommand-owned flags preserved verbatim for generate",
			in:   []string{"generate", "-passphrase", "-words=5"},
			want: []string{"generate", "-passphrase", "-words=5"},
		},
		{
			name: "double-dash stops hoisting",
			in:   []string{"list", "--", "-detailed"},
			want: []string{"list", "--", "-detailed"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeCLIArgs(makeFS(), tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("normalizeCLIArgs(%v)\n got: %v\nwant: %v", tc.in, got, tc.want)
			}
		})
	}
}

func runCLIWithEnv(t *testing.T, bin string, env []string, args ...string) (string, string, error) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func baseEnvWithoutMasterPW(homeDir, sessionSock string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "MASTERPW=") || strings.HasPrefix(kv, "ENPASS_VAULT=") || strings.HasPrefix(kv, "ENPASS_SESSION_SOCK=") || strings.HasPrefix(kv, "HOME=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+homeDir,
		"ENPASS_SESSION_SOCK="+sessionSock,
		"NO_COLOR=1",
	)
	return env
}

func TestV2QoL_EndToEnd(t *testing.T) {
	bin := buildCLIBinary(t)

	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	vaultDir := filepath.Join(tmp, "vault")
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		t.Fatalf("mkdir vault: %v", err)
	}
	copyVaultDir(t, filepath.Join("..", "..", "test"), vaultDir)

	cfgPath := filepath.Join(tmp, "config.toml")
	sockDir := shortSocketTempDir(t)
	sessionSock := filepath.Join(sockDir, "session.sock")

	envNoPW := baseEnvWithoutMasterPW(homeDir, sessionSock)
	envWithPW := append(append([]string(nil), envNoPW...), "MASTERPW="+integrationVaultPassword)

	// 1. init wizard (non-interactive) writes config.toml.
	t.Run("InitAndUnifiedConfig", func(t *testing.T) {
		stdout, stderr, err := runCLIWithEnv(t, bin, envNoPW,
			"-nonInteractive", "init", "-vault="+vaultDir, "-out="+cfgPath, "-unlock=prompt", "-clear=0",
		)
		if err != nil {
			t.Fatalf("init failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("config.toml not created: %v", err)
		}
		if !strings.Contains(string(data), vaultDir) {
			t.Fatalf("config.toml missing vault path %q:\n%s", vaultDir, string(data))
		}

		// Zero-flag list via -config (clean stdout table, no logrus prefix).
		out, errOut, err := runCLIWithEnv(t, bin, envWithPW, "-config="+cfgPath, "list")
		if err != nil {
			t.Fatalf("list via config.toml failed: %v\nstderr:\n%s", err, errOut)
		}
		if !strings.Contains(out, "TITLE") || strings.Contains(out, "level=info") {
			t.Fatalf("expected clean table on stdout, got:\n%s", out)
		}
	})

	// 2. Dual-position flags + built-in password generator on create.
	var generatedPass string
	t.Run("CreateWithPostCommandFlagsAndGenerate", func(t *testing.T) {
		_, stderr, err := runCLIWithEnv(t, bin, envWithPW,
			"-config="+cfgPath, "create", "-title=QoL App", "-login=alice@example.com", "-generate",
		)
		if err != nil {
			t.Fatalf("create -generate failed: %v\nstderr:\n%s", err, stderr)
		}

		out, stderr, err := runCLIWithEnv(t, bin, envWithPW,
			"-config="+cfgPath, "pass", "QoL App",
		)
		if err != nil {
			t.Fatalf("pass failed: %v\nstderr:\n%s", err, stderr)
		}
		generatedPass = strings.TrimSpace(out)
		if len(generatedPass) != 24 {
			t.Fatalf("expected 24-char generated password, got len=%d (%q)", len(generatedPass), generatedPass)
		}
	})

	// 3. Standalone generate & shell completion.
	t.Run("GenerateAndCompletion", func(t *testing.T) {
		pwOut, _, err := runCLIWithEnv(t, bin, envNoPW, "generate", "-length=32", "-no-symbols")
		if err != nil {
			t.Fatalf("generate failed: %v", err)
		}
		if len(strings.TrimSpace(pwOut)) != 32 {
			t.Fatalf("expected 32-char password, got %q", strings.TrimSpace(pwOut))
		}

		ppOut, _, err := runCLIWithEnv(t, bin, envNoPW, "generate", "-passphrase", "-words=5", "-sep=_")
		if err != nil {
			t.Fatalf("generate -passphrase failed: %v", err)
		}
		if len(strings.Split(strings.TrimSpace(ppOut), "_")) != 5 {
			t.Fatalf("expected 5-word passphrase, got %q", strings.TrimSpace(ppOut))
		}

		for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
			cOut, _, err := runCLIWithEnv(t, bin, envNoPW, "completion", sh)
			if err != nil {
				t.Fatalf("completion %s failed: %v", sh, err)
			}
			if !strings.Contains(cOut, "ssh-setup") || !strings.Contains(cOut, "unlock") {
				t.Fatalf("completion %s missing expected commands:\n%s", sh, cOut)
			}
		}
	})

	// 4. Secret references: read, inject, run (with stdout secret masking).
	t.Run("ReadInjectAndRunMasking", func(t *testing.T) {
		valOut, stderr, err := runCLIWithEnv(t, bin, envWithPW,
			"-config="+cfgPath, "read", "-no-newline", "enpass:///QoL App/password",
		)
		if err != nil {
			t.Fatalf("read failed: %v\nstderr:\n%s", err, stderr)
		}
		if valOut != generatedPass {
			t.Fatalf("read password mismatch: got %q, want %q", valOut, generatedPass)
		}

		userOut, stderr, err := runCLIWithEnv(t, bin, envWithPW,
			"-config="+cfgPath, "read", "-no-newline", "enpass:///QoL App/username",
		)
		if err != nil {
			t.Fatalf("read username failed: %v\nstderr:\n%s", err, stderr)
		}
		if userOut != "alice@example.com" {
			t.Fatalf("read username mismatch: got %q", userOut)
		}

		// inject template
		tplPath := filepath.Join(tmp, "app.conf.tpl")
		renderedPath := filepath.Join(tmp, "app.conf")
		if err := os.WriteFile(tplPath, []byte("user={{ enpass:///QoL App/username }}\npass={{ enpass:///QoL App/password }}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, stderr, err := runCLIWithEnv(t, bin, envWithPW,
			"-config="+cfgPath, "inject", "-i="+tplPath, "-o="+renderedPath,
		); err != nil {
			t.Fatalf("inject failed: %v\nstderr:\n%s", err, stderr)
		}
		rendered, err := os.ReadFile(renderedPath)
		if err != nil {
			t.Fatal(err)
		}
		wantRendered := fmt.Sprintf("user=alice@example.com\npass=%s\n", generatedPass)
		if string(rendered) != wantRendered {
			t.Fatalf("inject mismatch:\n got: %q\nwant: %q", string(rendered), wantRendered)
		}

		// run --env-file with stdout masking
		if runtime.GOOS != "windows" {
			envTpl := filepath.Join(tmp, ".env.tpl")
			if err := os.WriteFile(envTpl, []byte("APP_SECRET=enpass:///QoL App/password\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, stderr, err := runCLIWithEnv(t, bin, envWithPW,
				"-config="+cfgPath, "run", "--env-file="+envTpl, "--",
				"sh", "-c", `printf "LEAK=%s LEN=%d\n" "$APP_SECRET" "${#APP_SECRET}"`,
			)
			if err != nil {
				t.Fatalf("run failed: %v\nstderr:\n%s", err, stderr)
			}
			if !strings.Contains(out, "LEN=24") {
				t.Fatalf("child did not receive full 24-char secret, stdout:\n%s", out)
			}
			if strings.Contains(out, generatedPass) {
				t.Fatalf("stdout leaked raw secret! output:\n%s", out)
			}
			if !strings.Contains(out, "<concealed by enpass-cli>") {
				t.Fatalf("expected masking placeholder in stdout, got:\n%s", out)
			}
		}
	})

	// 5. Session daemon: unlock -> status -> passwordless list -> lock -> fails without password.
	if runtime.GOOS != "windows" {
		t.Run("SessionDaemonUnlockStatusAndLock", func(t *testing.T) {
			t.Cleanup(func() {
				_, _, _ = runCLIWithEnv(t, bin, envNoPW, "-config="+cfgPath, "lock")
				_ = daemon.NewClient(sessionSock).Stop()
			})

			out, stderr, err := runCLIWithEnv(t, bin, envWithPW,
				"-config="+cfgPath, "unlock", "-timeout=2m",
			)
			if err != nil {
				t.Fatalf("unlock failed: %v\nstdout:\n%s\nstderr:\n%s", err, out, stderr)
			}

			stOut, stderr, err := runCLIWithEnv(t, bin, envNoPW,
				"-config="+cfgPath, "-json", "status",
			)
			if err != nil {
				t.Fatalf("status failed: %v\nstderr:\n%s", err, stderr)
			}
			var st struct {
				SessionRunning bool `json:"session_running"`
				SessionVaults  []struct {
					VaultPath string `json:"vault_path"`
				} `json:"session_vaults"`
			}
			if err := json.Unmarshal([]byte(stOut), &st); err != nil {
				t.Fatalf("unmarshal status JSON: %v\nraw:\n%s", err, stOut)
			}
			if !st.SessionRunning || len(st.SessionVaults) != 1 {
				t.Fatalf("expected running session with 1 vault, got: %+v", st)
			}

			// List WITHOUT MASTERPW and with -nonInteractive succeeds via session daemon!
			listOut, stderr, err := runCLIWithEnv(t, bin, envNoPW,
				"-config="+cfgPath, "-nonInteractive", "list",
			)
			if err != nil {
				t.Fatalf("passwordless list via session daemon failed: %v\nstderr:\n%s", err, stderr)
			}
			if !strings.Contains(listOut, "QoL App") {
				t.Fatalf("expected QoL App in passwordless list output:\n%s", listOut)
			}

			// Lock wipes the session daemon cache.
			if _, stderr, err := runCLIWithEnv(t, bin, envNoPW, "-config="+cfgPath, "lock"); err != nil {
				t.Fatalf("lock failed: %v\nstderr:\n%s", err, stderr)
			}

			// Subsequent non-interactive list without MASTERPW must fail.
			if _, _, err := runCLIWithEnv(t, bin, envNoPW,
				"-config="+cfgPath, "-nonInteractive", "list",
			); err == nil {
				t.Fatal("expected list without MASTERPW to fail after lock, but it succeeded")
			}
		})
	}

	// 6. SSH Agent 2.0: ssh-sync-config + ssh-status / ssh-reload / ssh-lock / ssh-doctor.
	if runtime.GOOS != "windows" {
		t.Run("SSHAgent2_SyncConfigControlAndDoctor", func(t *testing.T) {
			// Generate a fresh SSH key into the vault.
			if _, stderr, err := runCLIWithEnv(t, bin, envWithPW,
				"-config="+cfgPath, "ssh-keygen", "-title=QoL SSH Key", "-algo=ed25519",
			); err != nil {
				t.Fatalf("ssh-keygen failed: %v\nstderr:\n%s", err, stderr)
			}

			agentSock := filepath.Join(sockDir, "agent.sock")
			sshDir := filepath.Join(homeDir, ".ssh")

			// Sync SSH config & public keys.
			syncOut, stderr, err := runCLIWithEnv(t, bin, envWithPW,
				"-config="+cfgPath, "ssh-sync-config", "-socket="+agentSock, "-ssh-dir="+sshDir,
			)
			if err != nil {
				t.Fatalf("ssh-sync-config failed: %v\nstderr:\n%s", err, stderr)
			}
			if !strings.Contains(syncOut, "Synced") {
				t.Fatalf("unexpected ssh-sync-config output: %s", syncOut)
			}
			managedCfg, err := os.ReadFile(filepath.Join(sshDir, "enpass", "config"))
			if err != nil {
				t.Fatalf("missing ~/.ssh/enpass/config: %v", err)
			}
			if !strings.Contains(string(managedCfg), agentSock) {
				t.Fatalf("managed ssh config missing IdentityAgent %q:\n%s", agentSock, string(managedCfg))
			}

			// Start live ssh-agent in background.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			agentCmd := exec.CommandContext(ctx, bin,
				"-config="+cfgPath, "ssh-agent", "-socket="+agentSock, "-approval=never",
			)
			agentCmd.Env = envWithPW
			var agentBuf syncBuffer
			agentCmd.Stdout = &agentBuf
			agentCmd.Stderr = &agentBuf
			if err := agentCmd.Start(); err != nil {
				t.Fatalf("start ssh-agent: %v", err)
			}
			defer func() {
				cancel()
				_ = agentCmd.Wait()
			}()

			// Wait for control socket to come up.
			ctlReady := false
			for i := 0; i < 40; i++ {
				if _, _, err := runCLIWithEnv(t, bin, envNoPW,
					"-config="+cfgPath, "-json", "ssh-status", "-socket="+agentSock,
				); err == nil {
					ctlReady = true
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if !ctlReady {
				cancel()
				_ = agentCmd.Wait()
				t.Fatalf("ssh-agent control socket did not become ready; agent logs:\n%s", agentBuf.String())
			}

			// ssh-status
			stOut, stderr, err := runCLIWithEnv(t, bin, envNoPW,
				"-config="+cfgPath, "-json", "ssh-status", "-socket="+agentSock,
			)
			if err != nil {
				t.Fatalf("ssh-status failed: %v\nstderr:\n%s", err, stderr)
			}
			var agentSt struct {
				OK       bool `json:"ok"`
				Locked   bool `json:"locked"`
				KeyCount int  `json:"key_count"`
			}
			if err := json.Unmarshal([]byte(stOut), &agentSt); err != nil {
				t.Fatalf("unmarshal ssh-status: %v\nraw:\n%s", err, stOut)
			}
			if !agentSt.OK || agentSt.Locked || agentSt.KeyCount < 1 {
				t.Fatalf("unexpected ssh-status: %+v", agentSt)
			}

			// ssh-reload
			if _, stderr, err := runCLIWithEnv(t, bin, envNoPW,
				"-config="+cfgPath, "ssh-reload", "-socket="+agentSock,
			); err != nil {
				t.Fatalf("ssh-reload failed: %v\nstderr:\n%s", err, stderr)
			}

			// ssh-lock
			lockOut, stderr, err := runCLIWithEnv(t, bin, envNoPW,
				"-config="+cfgPath, "-json", "ssh-lock", "-socket="+agentSock,
			)
			if err != nil {
				t.Fatalf("ssh-lock failed: %v\nstderr:\n%s", err, stderr)
			}
			if err := json.Unmarshal([]byte(lockOut), &agentSt); err != nil {
				t.Fatalf("unmarshal ssh-lock: %v", err)
			}
			if !agentSt.Locked {
				t.Fatalf("expected ssh-agent locked=true after ssh-lock, got: %+v", agentSt)
			}

			// ssh-doctor
			envWithSock := append(append([]string(nil), envNoPW...), "SSH_AUTH_SOCK="+agentSock)
			docOut, stderr, err := runCLIWithEnv(t, bin, envWithSock,
				"-config="+cfgPath, "ssh-doctor", "-socket="+agentSock,
			)
			if err != nil {
				t.Fatalf("ssh-doctor failed: %v\nstdout:\n%s\nstderr:\n%s", err, docOut, stderr)
			}
			if !strings.Contains(docOut, "[OK]") {
				t.Fatalf("expected [OK] checks in ssh-doctor output:\n%s", docOut)
			}
		})
	}
}
