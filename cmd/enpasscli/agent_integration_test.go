package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func shortSocketTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ep-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

const integrationVaultPassword = "absolutely-No-clue"

func buildCLIBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "enpasscli")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}
	return bin
}

func copyVaultDir(t *testing.T, src, dst string) {
	t.Helper()
	for _, name := range []string{"vault.enpassdb", "vault.json"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dst, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func runCLI(t *testing.T, bin string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "MASTERPW="+integrationVaultPassword)
	cmd.Env = append(cmd.Env, extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("enpasscli %v failed: %v\nstdout:\n%s\nstderr:\n%s", args, err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

// startTestSSHServer launches a minimal in-process OpenSSH-compatible server
// that accepts only allowedKey and replies "hello-from-test-sshd\n" to any exec request.
func startTestSSHServer(t *testing.T, allowedKey ssh.PublicKey) (addr string, closeFn func()) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	allowedBlob := allowedKey.Marshal()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), allowedBlob) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized key %s", ssh.FingerprintSHA256(key))
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test sshd: %v", err)
	}

	go func() {
		for {
			nConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)

				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
						continue
					}
					ch, requests, err := newChan.Accept()
					if err != nil {
						return
					}
					go func(in <-chan *ssh.Request) {
						defer ch.Close()
						for req := range in {
							switch req.Type {
							case "exec":
								_ = req.Reply(true, nil)
								_, _ = io.WriteString(ch, "hello-from-test-sshd\n")
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								return
							default:
								_ = req.Reply(false, nil)
							}
						}
					}(requests)
				}
			}(nConn)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestCLI_SSHKeyLifecycle_Clone_SSHAuth_GitSign_And_HotReload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket + OpenSSH CLI integration test runs on Linux/macOS")
	}

	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh binary not found in PATH")
	}
	sshAddBin, err := exec.LookPath("ssh-add")
	if err != nil {
		t.Skip("ssh-add binary not found in PATH")
	}
	sshKeygenBin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen binary not found in PATH")
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not found in PATH")
	}

	bin := buildCLIBinary(t)

	// === Step 1: Machine A — Add SSH keys to the Enpass vault ===
	machineAVault := t.TempDir()
	copyVaultDir(t, "../../test", machineAVault)

	// 1a. Generate an Ed25519 key directly inside the vault.
	edPubOut := strings.TrimSpace(runCLI(t, bin, nil,
		"-vault="+machineAVault, "ssh-keygen",
		"-title=GitHub Ed25519", "-algo=ed25519", "-tag=ssh",
	))
	if !strings.HasPrefix(edPubOut, "ssh-ed25519 ") {
		t.Fatalf("unexpected ssh-keygen ed25519 output: %q", edPubOut)
	}
	edPubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(edPubOut))
	if err != nil {
		t.Fatalf("parse ed25519 pubkey: %v", err)
	}

	// 1b. Generate an RSA-2048 key directly inside the vault.
	rsaPubOut := strings.TrimSpace(runCLI(t, bin, nil,
		"-vault="+machineAVault, "ssh-keygen",
		"-title=Server RSA", "-algo=rsa2048", "-tag=ssh",
	))
	if !strings.HasPrefix(rsaPubOut, "ssh-rsa ") {
		t.Fatalf("unexpected ssh-keygen rsa output: %q", rsaPubOut)
	}
	rsaPubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rsaPubOut))
	if err != nil {
		t.Fatalf("parse rsa pubkey: %v", err)
	}

	// 1c. Create an external ECDSA key file with ssh-keygen, import it into the vault,
	// and immediately delete the file from disk to prove the agent only uses the vault copy.
	importDir := t.TempDir()
	extKeyPath := filepath.Join(importDir, "id_ecdsa")
	genExt := exec.Command(sshKeygenBin, "-t", "ecdsa", "-b", "256", "-N", "", "-f", extKeyPath, "-C", "ext-ecdsa")
	if out, err := genExt.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen external ecdsa failed: %v\n%s", err, string(out))
	}
	ecPubOut := strings.TrimSpace(runCLI(t, bin, nil,
		"-vault="+machineAVault, "ssh-import",
		"-title=Imported ECDSA", "-file="+extKeyPath, "-tag=ssh",
	))
	if !strings.HasPrefix(ecPubOut, "ecdsa-sha2-nistp256 ") {
		t.Fatalf("unexpected ssh-import ecdsa output: %q", ecPubOut)
	}
	_ = os.Remove(extKeyPath)
	_ = os.Remove(extKeyPath + ".pub")

	// === Step 2: Clone vault to Machine B & export public keys ===
	machineBVault := t.TempDir()
	copyVaultDir(t, machineAVault, machineBVault)

	pubListOut := runCLI(t, bin, nil, "-vault="+machineBVault, "ssh-pub", "-tag=ssh")
	for _, want := range []string{"GitHub Ed25519", "Server RSA", "Imported ECDSA"} {
		if !strings.Contains(pubListOut, want) {
			t.Fatalf("ssh-pub on cloned vault missing %q:\n%s", want, pubListOut)
		}
	}

	// Export individual .pub files for OpenSSH IdentityFile + IdentitiesOnly yes.
	sshDir := t.TempDir()
	edPubFile := filepath.Join(sshDir, "github_ed25519.pub")
	rsaPubFile := filepath.Join(sshDir, "server_rsa.pub")
	if err := os.WriteFile(edPubFile, []byte(edPubOut+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rsaPubFile, []byte(rsaPubOut+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// === Step 3: Start enpass-cli ssh-agent on Machine B using agent.toml ===
	sockPath := filepath.Join(shortSocketTempDir(t), "agent.sock")
	agentConfigPath := filepath.Join(t.TempDir(), "agent.toml")
	agentTOML := fmt.Sprintf(`
socket = %q
auto_lock = "1h"
approval = "never"
cache_public_keys = true

[[vaults]]
name = "MachineB"
path = %q
unlock = "prompt"

# Explicit offer order: RSA first, then all remaining ssh-tagged keys
[[ssh-keys]]
item = "Server RSA"
vault = "MachineB"

[[ssh-keys]]
tag = "ssh"
vault = "MachineB"
`, sockPath, machineBVault)
	if err := os.WriteFile(agentConfigPath, []byte(agentTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	agentCtx, stopAgent := context.WithCancel(context.Background())
	defer stopAgent()

	agentCmd := exec.CommandContext(agentCtx, bin, "ssh-agent", "-agent-config="+agentConfigPath)
	agentCmd.Env = append(os.Environ(), "MASTERPW="+integrationVaultPassword)
	var agentOut, agentErr syncBuffer
	agentCmd.Stdout = &agentOut
	agentCmd.Stderr = &agentErr
	if err := agentCmd.Start(); err != nil {
		t.Fatalf("start ssh-agent: %v", err)
	}
	defer func() {
		stopAgent()
		_ = agentCmd.Wait()
	}()

	// Wait for socket to be ready.
	var dialErr error
	for i := 0; i < 60; i++ {
		var c net.Conn
		c, dialErr = net.DialTimeout("unix", sockPath, 100*time.Millisecond)
		if dialErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if dialErr != nil {
		stopAgent()
		_ = agentCmd.Wait()
		t.Fatalf("ssh-agent socket did not become ready: %v\nstdout:\n%s\nstderr:\n%s", dialErr, agentOut.String(), agentErr.String())
	}

	// Verify ssh-add -l lists all 3 keys in the exact agent.toml order (Server RSA first).
	listCmd := exec.Command(sshAddBin, "-l")
	listCmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sockPath)
	listOutBytes, err := listCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-add -l failed: %v\n%s", err, string(listOutBytes))
	}
	lines := strings.Split(strings.TrimSpace(string(listOutBytes)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 keys from ssh-add -l, got %d:\n%s", len(lines), string(listOutBytes))
	}
	if !strings.Contains(lines[0], "Server RSA") {
		t.Errorf("expected first key to be Server RSA per agent.toml ordering, got: %s", lines[0])
	}

	// Verify read-only behavior: ssh-add -D must fail.
	delCmd := exec.Command(sshAddBin, "-D")
	delCmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sockPath)
	if err := delCmd.Run(); err == nil {
		t.Error("expected ssh-add -D to fail on read-only vault agent")
	}

	// === Step 4: Real OpenSSH client authentication against in-process sshd ===
	for _, tc := range []struct {
		name    string
		pubKey  ssh.PublicKey
		pubFile string
	}{
		{name: "Ed25519", pubKey: edPubKey, pubFile: edPubFile},
		{name: "RSA-SHA2", pubKey: rsaPubKey, pubFile: rsaPubFile},
	} {
		t.Run("RealSSH_"+tc.name, func(t *testing.T) {
			addr, closeServer := startTestSSHServer(t, tc.pubKey)
			defer closeServer()

			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				t.Fatal(err)
			}

			sshCmd := exec.Command(sshBin,
				"-p", port,
				"-o", "IdentityAgent="+sockPath,
				"-o", "IdentitiesOnly=yes",
				"-i", tc.pubFile,
				"-o", "StrictHostKeyChecking=no",
				"-o", "UserKnownHostsFile=/dev/null",
				"-o", "BatchMode=yes",
				"-o", "PreferredAuthentications=publickey",
				"tester@"+host,
				"echo ok",
			)
			// Deliberately clear SSH_AUTH_SOCK so IdentityAgent is tested directly.
			sshCmd.Env = filterEnv(os.Environ(), "SSH_AUTH_SOCK")
			out, err := sshCmd.CombinedOutput()
			if err != nil {
				t.Fatalf("real ssh auth (%s) failed: %v\n%s", tc.name, err, string(out))
			}
			if !strings.Contains(string(out), "hello-from-test-sshd") {
				t.Fatalf("unexpected ssh output (%s): %q", tc.name, string(out))
			}
		})
	}

	// === Step 5: Real Git commit signing using `enpass-cli ssh-sign` ===
	t.Run("RealGitCommitSigning", func(t *testing.T) {
		repoDir := t.TempDir()
		runGit := func(env []string, gArgs ...string) string {
			t.Helper()
			c := exec.Command(gitBin, gArgs...)
			c.Dir = repoDir
			c.Env = env
			out, err := c.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v failed: %v\n%s", gArgs, err, string(out))
			}
			return string(out)
		}

		// Create a tiny gpg.ssh.program wrapper calling `enpasscli ssh-sign "$@"`.
		signWrapper := filepath.Join(t.TempDir(), "enpass-ssh-sign.sh")
		wrapperBody := fmt.Sprintf("#!/bin/sh\nexec %q ssh-sign \"$@\"\n", bin)
		if err := os.WriteFile(signWrapper, []byte(wrapperBody), 0o700); err != nil {
			t.Fatal(err)
		}

		allowedSigners := filepath.Join(repoDir, "allowed_signers")
		if err := os.WriteFile(allowedSigners, []byte("dev@example.com "+edPubOut+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Strip SSH_AUTH_SOCK and pass ENPASS_SSH_AUTH_SOCK to prove ssh-sign works
		// without setting SSH_AUTH_SOCK globally (1Password op-ssh-sign parity).
		gitEnv := append(filterEnv(os.Environ(), "SSH_AUTH_SOCK"), "ENPASS_SSH_AUTH_SOCK="+sockPath)

		runGit(gitEnv, "init")
		runGit(gitEnv, "config", "user.name", "Enpass Tester")
		runGit(gitEnv, "config", "user.email", "dev@example.com")
		runGit(gitEnv, "config", "gpg.format", "ssh")
		runGit(gitEnv, "config", "gpg.ssh.program", signWrapper)
		runGit(gitEnv, "config", "gpg.ssh.allowedSignersFile", allowedSigners)
		runGit(gitEnv, "config", "user.signingkey", "key::"+edPubOut)
		runGit(gitEnv, "config", "commit.gpgsign", "true")

		if err := os.WriteFile(filepath.Join(repoDir, "README.txt"), []byte("signed\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(gitEnv, "add", "README.txt")
		runGit(gitEnv, "commit", "-m", "Signed via enpass-cli ssh-agent")

		verifyOut := runGit(gitEnv, "verify-commit", "HEAD")
		if !strings.Contains(verifyOut, "Good \"git\" signature for dev@example.com") {
			t.Fatalf("unexpected git verify-commit output:\n%s", verifyOut)
		}
	})

	// === Step 6: Hot-reload — add a 4th key while the agent is already running ===
	_ = runCLI(t, bin, nil,
		"-vault="+machineBVault, "ssh-keygen",
		"-title=HotReload Key", "-algo=ed25519", "-tag=ssh",
	)
	// Ensure vault mtime strictly advances even on 1-second timestamp filesystems.
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(filepath.Join(machineBVault, "vault.enpassdb"), future, future)

	var hotOut string
	for i := 0; i < 20; i++ {
		c := exec.Command(sshAddBin, "-l")
		c.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sockPath)
		out, err := c.CombinedOutput()
		if err == nil && strings.Contains(string(out), "HotReload Key") {
			hotOut = string(out)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(hotOut, "HotReload Key") {
		t.Fatalf("expected hot-reloaded key 'HotReload Key' to appear in ssh-add -l without restarting agent; last output:\n%s", hotOut)
	}
}

func filterEnv(env []string, dropKey string) []string {
	prefix := dropKey + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}
