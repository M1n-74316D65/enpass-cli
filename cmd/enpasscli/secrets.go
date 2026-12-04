package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/hazcod/enpass-cli/pkg/config"
	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/hazcod/enpass-cli/pkg/secretref"
	"github.com/sirupsen/logrus"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func makeSecretResolver(logger *logrus.Logger, args *Args) *secretref.Resolver {
	return secretref.NewResolver(func(vaultName string) (*enpass.Vault, error) {
		target := vaultName
		if target == "" {
			target = *args.vaultPath
		}
		vc, err := args.cfg.ResolveVault(target)
		if err != nil {
			return nil, err
		}
		v, err := enpass.NewVault(vc.Path, logger.Level)
		if err != nil {
			return nil, err
		}
		creds, store := resolveVaultCredentials(logger, args, vc)
		if err := v.OpenReadOnly(creds); err != nil {
			return nil, err
		}
		if store != nil {
			_ = store.Write(creds.DBKey)
		}
		return v, nil
	})
}

func runReadCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdRead, flag.ExitOnError)
	noNewline := fs.Bool("no-newline", false, "Do not print a trailing newline.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse read flags")
	}
	if fs.NArg() != 1 {
		logger.Fatal("read requires a single secret reference: enpass-cli read \"enpass://<vault>/<item>/<field>\"")
	}

	resolver := makeSecretResolver(logger, args)
	val, err := resolver.ResolveURI(fs.Arg(0))
	if err != nil {
		logger.WithError(err).Fatal("could not resolve secret reference")
	}
	if *noNewline {
		fmt.Print(val)
	} else {
		fmt.Println(val)
	}
}

func writeFileAtomic(dest string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return fmt.Errorf("could not create output directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".enpass-tmp-*")
	if err != nil {
		return fmt.Errorf("could not create temporary file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("could not write file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("could not set file permissions: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("could not sync file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("could not close file: %w", err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return fmt.Errorf("could not finalize file: %w", err)
	}
	cleanup = false
	return nil
}

func runInjectCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdInject, flag.ExitOnError)
	inFile := fs.String("i", "", "Input template file (defaults to stdin).")
	outFile := fs.String("o", "", "Output file path (defaults to stdout).")
	overwrite := fs.Bool("f", false, "Overwrite output file if it already exists.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse inject flags")
	}

	var (
		raw []byte
		err error
	)
	if *inFile != "" {
		raw, err = os.ReadFile(config.ExpandPath(*inFile))
	} else {
		raw, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		logger.WithError(err).Fatal("could not read template input")
	}

	resolver := makeSecretResolver(logger, args)
	rendered, _, err := resolver.RenderTemplate(string(raw))
	if err != nil {
		logger.WithError(err).Fatal("could not inject secrets")
	}

	if *outFile == "" {
		fmt.Print(rendered)
		return
	}

	dest := config.ExpandPath(*outFile)
	if !*overwrite {
		if _, statErr := os.Stat(dest); statErr == nil {
			logger.Fatalf("output file %q already exists (pass -f to overwrite)", dest)
		}
	}
	if err := writeFileAtomic(dest, []byte(rendered), 0o600); err != nil {
		logger.WithError(err).Fatal("could not write injected output")
	}
}

func runRunCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdRun, flag.ExitOnError)
	var envFiles stringSliceFlag
	fs.Var(&envFiles, "env-file", "Path to .env template file containing enpass:// references (repeatable).")
	noMasking := fs.Bool("no-masking", false, "Do not redact resolved secret values from child stdout/stderr.")
	if err := fs.Parse(args.filters); err != nil {
		logger.WithError(err).Fatal("could not parse run flags")
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		logger.Fatal("run requires a command: enpass-cli run [--env-file=.env.tpl] -- <command> [args...]")
	}

	resolver := makeSecretResolver(logger, args)
	envMap := make(map[string]string)
	var envOrder []string
	setEnv := func(k, v string) {
		if _, exists := envMap[k]; !exists {
			envOrder = append(envOrder, k)
		}
		envMap[k] = v
	}

	// Start with current process environment, stripping vault unlock credentials
	// so MASTERPW / ENP_PIN / ENP_PIN_PEPPER do not leak unmasked to child processes.
	for _, kv := range os.Environ() {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			k := kv[:eq]
			if k == "MASTERPW" || k == "ENP_PIN" || k == "ENP_PIN_PEPPER" {
				continue
			}
			setEnv(k, kv[eq+1:])
		}
	}

	// Overlay --env-file entries.
	for _, path := range envFiles {
		entries, err := secretref.ParseEnvFile(config.ExpandPath(path))
		if err != nil {
			logger.WithError(err).Fatalf("could not parse env file %q", path)
		}
		for _, e := range entries {
			setEnv(e.Key, e.Value)
		}
	}

	// Resolve any enpass:// references in env values.
	var resolvedSecrets []string
	for _, k := range envOrder {
		v := envMap[k]
		if secretref.IsRef(v) {
			resolved, err := resolver.ResolveURI(v)
			if err != nil {
				logger.WithError(err).Fatalf("could not resolve %s=%s", k, v)
			}
			envMap[k] = resolved
			resolvedSecrets = append(resolvedSecrets, resolved)
		}
	}

	finalEnv := make([]string, 0, len(envOrder))
	for _, k := range envOrder {
		finalEnv = append(finalEnv, k+"="+envMap[k])
	}

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = finalEnv
	cmd.Stdin = os.Stdin
	var stdoutMasker, stderrMasker *secretref.MaskingWriter
	if *noMasking || len(resolvedSecrets) == 0 {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	} else {
		stdoutMasker = secretref.NewMaskingWriter(os.Stdout, resolvedSecrets)
		stderrMasker = secretref.NewMaskingWriter(os.Stderr, resolvedSecrets)
		cmd.Stdout = stdoutMasker
		cmd.Stderr = stderrMasker
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	if err := cmd.Start(); err != nil {
		logger.WithError(err).Fatalf("could not start command %q", cmdArgs[0])
	}

	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case sig := <-sigCh:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			}
		}
	}()

	waitErr := cmd.Wait()
	close(done)

	if stdoutMasker != nil {
		_ = stdoutMasker.Flush()
	}
	if stderrMasker != nil {
		_ = stderrMasker.Flush()
	}

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			os.Exit(exitExitCode(exitErr))
		}
		logger.WithError(waitErr).Fatal("command failed")
	}
}

func exitExitCode(exitErr *exec.ExitError) int {
	code := exitErr.ExitCode()
	if code >= 0 {
		return code
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return 1
}
