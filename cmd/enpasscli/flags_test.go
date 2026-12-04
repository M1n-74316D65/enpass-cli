package main

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestFlags_TrailingValueAndGlobalHoisting(t *testing.T) {
	makeFS := func() *flag.FlagSet {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.String("vault", "", "")
		fs.String("config", "", "")
		fs.String("title", "", "")
		fs.Bool("json", false, "")
		return fs
	}

	// Trailing value flag without value must NOT eat command name.
	got := normalizeCLIArgs(makeFS(), []string{"list", "-vault"})
	want := []string{"list", "-vault"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("trailing value flag:\n got: %v\nwant: %v", got, want)
	}

	// Unambiguous global flags after non-passthrough subcommand ARE hoisted.
	got = normalizeCLIArgs(makeFS(), []string{"status", "-json"})
	want = []string{"-json", "status"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("status -json:\n got: %v\nwant: %v", got, want)
	}

	// Shadowed subcommand flags stay with subcommand (e.g. ssh-import -title).
	got = normalizeCLIArgs(makeFS(), []string{"ssh-import", "-vault=/tmp/v", "-title=GitHub"})
	want = []string{"-vault=/tmp/v", "ssh-import", "-title=GitHub"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ssh-import shadowed title:\n got: %v\nwant: %v", got, want)
	}

	// Triple-dash token is not stripped as flag.
	if name, _ := splitFlagName("---sort"); name != "" {
		t.Fatalf("expected empty flag name for ---sort, got %q", name)
	}

	// Subcommand flag reordering works for `attach get "AWS Prod" cert.pem -o ./out`.
	attachFS := flag.NewFlagSet("attach get", flag.ContinueOnError)
	outFlag := attachFS.String("o", "", "")
	forceFlag := attachFS.Bool("f", false, "")
	reordered := reorderFlagsForFlagSet(attachFS, []string{"AWS Prod", "cert.pem", "-o", "./out", "-f"})
	if err := attachFS.Parse(reordered); err != nil {
		t.Fatalf("attachFS.Parse: %v", err)
	}
	if *outFlag != "./out" || !*forceFlag || attachFS.NArg() != 2 || attachFS.Arg(0) != "AWS Prod" || attachFS.Arg(1) != "cert.pem" {
		t.Fatalf("unexpected attach parse: out=%q force=%v args=%v", *outFlag, *forceFlag, attachFS.Args())
	}
}

func TestCLI_RunStripsMasterPW_And_MasksChunkBoundary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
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
		"ENP_PIN=12345678",
	)
	if _, stderr, err := runCLIWithEnv(t, bin, env,
		"-vault="+vaultDir, "create", "-title=ChunkApp", "-login=u", "-password=chunk-secret-value-xyz",
	); err != nil {
		t.Fatalf("create failed: %v\n%s", err, stderr)
	}

	envTpl := filepath.Join(tmp, ".env.tpl")
	if err := os.WriteFile(envTpl, []byte("APP_SECRET=enpass:///ChunkApp/password\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, stderr, err := runCLIWithEnv(t, bin, env,
		"-vault="+vaultDir, "run", "--env-file="+envTpl, "--",
		"sh", "-c", `printf "MPW=[%s] PIN=[%s] " "$MASTERPW" "$ENP_PIN"; printf "chunk-secret-"; sleep 0.05; printf "value-xyz\n"`,
	)
	if err != nil {
		t.Fatalf("run failed: %v\nstderr:\n%s", err, stderr)
	}
	if !strings.Contains(out, "MPW=[] PIN=[]") {
		t.Fatalf("expected MASTERPW and ENP_PIN to be stripped from child env, got:\n%s", out)
	}
	if strings.Contains(out, "chunk-secret-value-xyz") {
		t.Fatalf("chunk-split secret leaked in stdout:\n%s", out)
	}
	if !strings.Contains(out, "<concealed by enpass-cli>") {
		t.Fatalf("expected masking placeholder in stdout, got:\n%s", out)
	}
}

func TestCLI_SSHGitSetup_POSIXSingleQuotedWrapper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX wrapper test")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not found")
	}

	bin := buildCLIBinary(t)
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	repoDir := filepath.Join(tmp, "repo")
	vaultDir := filepath.Join(tmp, "vault")
	for _, d := range []string{homeDir, repoDir, vaultDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	copyVaultDir(t, filepath.Join("..", "..", "test"), vaultDir)

	env := append(baseEnvWithoutMasterPW(homeDir, filepath.Join(shortSocketTempDir(t), "s.sock")),
		"MASTERPW="+integrationVaultPassword,
	)

	if _, stderr, err := runCLIWithEnv(t, bin, env,
		"-vault="+vaultDir, "ssh-keygen", "-title=GitSignKey", "-algo=ed25519",
	); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, stderr)
	}

	gitInit := exec.Command("git", "init")
	gitInit.Dir = repoDir
	gitInit.Env = env
	if out, err := gitInit.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, string(out))
	}

	evilSock := filepath.Join(tmp, "$(touch "+filepath.Join(tmp, "pwned")+").sock")
	cmd := exec.Command(bin, "-vault="+vaultDir, "ssh-git-setup", "-local", "-email=dev@example.com", "-socket="+evilSock, "GitSignKey")
	cmd.Dir = repoDir
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-git-setup: %v\n%s", err, string(out))
	}

	wrapperBytes, err := os.ReadFile(filepath.Join(homeDir, ".ssh", "enpass", "ssh-sign.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// Running the wrapper script under /bin/sh (it will fail on ssh-keygen -V or exit, that's fine)
	// MUST NOT evaluate $(touch .../pwned)!
	shCmd := exec.Command("/bin/sh", filepath.Join(homeDir, ".ssh", "enpass", "ssh-sign.sh"), "-V")
	shCmd.Env = env
	_, _ = shCmd.CombinedOutput()
	if _, err := os.Stat(filepath.Join(tmp, "pwned")); err == nil {
		t.Fatalf("command injection executed from ssh-sign.sh! script:\n%s", string(wrapperBytes))
	}
}
