enpass-cli
==========

A commandline utility for the Enpass password manager.

Installation
-----
Go get yourself a compiled binary from [the releases page](https://github.com/M1n-74316D65/enpass-cli/releases).

Quick Start (Zero-Flag Workflow)
-----
Run the interactive setup wizard once to auto-discover your Enpass vaults and generate `~/.config/enpass-cli/config.toml`:

```shell
$ enpasscli init
$ enpasscli unlock              # cache derived DB key in RAM (4h TTL by default)
$ enpasscli list                # instant (<10ms), zero flags needed
$ enpasscli ui                  # 2-pane interactive fuzzy TUI with live TOTP
```

CLI Usage
-----
Flags can be placed either **before or after** classic commands (`enpasscli list -detailed github` and `enpasscli -detailed list github` both work).

```shell
$ # list anything containing 'twitter' (clean table output on stdout, without password)
$ enpasscli list twitter

$ # show passwords of 'enpass.com' (or pass -detailed for all fields + TOTP)
$ enpasscli show enpass.com
$ enpasscli show -detailed github

$ # copy password (auto-clears clipboard after 45s by default)
$ enpasscli copy reddit.com
$ enpasscli copy -field=username reddit.com
$ enpasscli copy -chain github.com          # copy password, press Enter to copy TOTP

$ # print, copy, or live-watch a TOTP 2FA code
$ enpasscli totp github.com
$ enpasscli totp -copy github.com
$ enpasscli totp -watch github.com

$ # print password to stdout, useful for scripting
$ password=$(enpasscli pass github.com)

$ # create or rotate entries with a built-in generated password
$ enpasscli create -title="My Service" -login="user@example.com" -generate -url="https://example.com"
$ enpasscli edit github.com -generate

$ # standalone password / Diceware passphrase generator
$ enpasscli generate -length=32 -copy
$ enpasscli generate -passphrase -words=5 -capitalize -number

$ # 1Password-style secret references (enpass://<vault>/<item>/<field>[?totp=1])
$ enpasscli read "enpass:///GitHub/password"
$ enpasscli run --env-file=.env.tpl -- npm start     # injects env vars & masks stdout/stderr
$ enpasscli inject -i config.tpl -o config.yaml      # renders {{ enpass://... }} templates

$ # list and extract vault attachments
$ enpasscli attach list
$ enpasscli attach get -o ./cert.pem "AWS Prod" cert.pem

$ # session management & status
$ enpasscli unlock -timeout=4h
$ enpasscli status
$ enpasscli lock

$ # shell integration & completion (bash, zsh, fish, powershell, nushell)
$ eval "$(enpasscli shell-init zsh)"
$ source <(enpasscli completion zsh)

$ # move to trash / restore / permanently delete
$ enpasscli trash github.com
$ enpasscli restore github.com
$ enpasscli delete github.com
```

Unified Configuration (`~/.config/enpass-cli/config.toml`)
-----
`enpasscli init` writes a unified `config.toml` (legacy `agent.toml` continues to work transparently). Vaults are resolved in order: `-vault` flag → `ENPASS_VAULT` env var → `default_vault` in `config.toml` → automatic OS vault discovery.

```toml
default_vault = "Personal"
sort = true
clipboard_clear = "45s"       # "0" disables clipboard auto-clear
output = "table"              # "table" | "compact" | "json"

[ssh-agent]
auto_lock = "4h"
approval = "per-app"          # "per-app" | "per-request" | "once" | "never"
approval_ttl = "until-lock"
cache_public_keys = true

[[vaults]]
name = "Personal"
path = "~/Documents/Enpass/Vaults/primary"
unlock = "keyring"            # "biometric" | "keyring" | "pin" | "prompt"

[[ssh-keys]]
item = "GitHub"
vault = "Personal"
hosts = ["github.com"]
user = "git"
```

Commands
-----
| Name | Description |
| :---: | --- |
| `init` | Interactive setup wizard (auto-discovers vaults & writes `config.toml`) |
| `unlock` | Unlock vault(s) into the in-memory session daemon for instant CLI calls |
| `lock` | Wipe all keys from the session daemon and lock any running `ssh-agent` |
| `status` | Show session daemon vaults/TTL and running SSH agent status |
| `list [FILTER]` | List vault entries matching FILTER without passwords (table/compact/JSON) |
| `show [FILTER]` | List vault entries matching FILTER with passwords and computed TOTP codes |
| `copy FILTER` | Copy password (or `-field` / `-chain`) to clipboard with auto-clear & Wayland/OSC 52 support |
| `pass FILTER` | Print the password of a vault entry matching FILTER to stdout |
| `totp FILTER` | Print, `-copy`, or `-watch` live RFC 6238 TOTP code |
| `read URI` | Resolve a single `enpass://<vault>/<item>/<field>[?totp=1]` secret reference |
| `run -- CMD` | Run a command with `enpass://` env vars resolved and secrets masked in stdout/stderr |
| `inject` | Render `{{ enpass://... }}` placeholders in config templates (`-i`, `-o`, `-f`) |
| `env [-shell=SH] VAR=FILTER` | Output entry field as shell-safe assignments (`posix`, `bash`, `zsh`, `fish`, `powershell`, JSON) |
| `generate` | Generate a cryptographically random password or Diceware passphrase |
| `attach list\|get` | List or extract inline and `.enpassattach` vault attachments |
| `ui` | Interactive 2-pane TUI with live fuzzy search, detail pane, live TOTP bar, and 1-key copy |
| `create` | Create a new entry in the vault (supports `-generate`) |
| `edit FILTER` | Edit an existing entry matching FILTER (supports `-generate`) |
| `trash FILTER` | Move an entry matching FILTER to the trash |
| `restore FILTER` | Restore an entry matching FILTER from the trash |
| `delete FILTER` | Permanently delete a trashed entry matching FILTER |
| `ssh-setup` | One-command wizard to configure the auto-start `ssh-agent` service, `~/.ssh/enpass/config`, and `~/.ssh/config` `Include` |
| `ssh-agent` | Run a 1Password-style, vault-backed SSH agent (see [docs/ssh-agent.md](docs/ssh-agent.md)) |
| `ssh-import` | Import an existing SSH private key into the vault |
| `ssh-keygen` | Generate a new SSH key directly into the vault |
| `ssh-pub [FILTER]` | Print OpenSSH public keys stored in the vault |
| `ssh-sync-config` | Export `.pub` keys and generate `~/.ssh/enpass/config` SSH host bookmarks |
| `ssh-git-setup` | One-command setup for Git SSH commit signing + `allowed_signers` |
| `ssh-sign` | Git `gpg.ssh.program` wrapper using `enpass-cli`'s SSH agent |
| `ssh-status` | Show running SSH agent state, loaded keys, and recent signing audit log |
| `ssh-lock` | Immediately lock the running SSH agent and zero key material |
| `ssh-reload` | Force reload of SSH keys from vaults in the running SSH agent |
| `ssh-doctor` | Diagnose SSH agent socket, permissions, `SSH_AUTH_SOCK`, `~/.ssh/config`, and Git signing |
| `ssh-ui` | Interactive Bubble Tea v2 TUI for SSH keys, live signing activity, approvals & doctor |
| `completion SHELL` | Output shell completion script for `bash`, `zsh`, `fish`, `powershell`, or `nushell` |
| `shell-init [SHELL]` | Output or `-install` shell integration (`SSH_AUTH_SOCK`, completions, `enpass-env`, optional keybindings) |
| `dryrun` | Opens the vault without reading anything from it |
| `version` | Print the version |
| `help` | Print the help text |

Flags
-----
| Name | Description |
| :---: | --- |
| `-config=PATH` | Path to unified `config.toml` (default: `~/.config/enpass-cli/config.toml`) |
| `-vault=PATH\|NAME` | Path or configured name of your Enpass vault |
| `-keyfile=PATH` | Path to your Enpass vault keyfile |
| `-type=TYPE` | The type of your card (password, ...) |
| `-log=LEVEL` | The log level (trace, debug, info, warn, error, fatal, panic) |
| `-nonInteractive` | Disable prompts and fail instead |
| `-json` | Output as JSON to stdout |
| `-compact` | Use legacy single-line log format for `list` and `show` |
| `-pin` | Enable Quick Unlock using a PIN |
| `-biometric` | Enable macOS biometric unlock through Keychain (Touch ID) |
| `-keyring` | Enable OS-native keyring unlock (macOS Keychain / Linux `secret-tool` / Windows Credential Manager) |
| `-and` | Combines filters with AND instead of default OR |
| `-exact` | Matches filters against the entire title/subtitle (case-insensitive) instead of as substrings |
| `-sort` | Sort the output by title and username of the `list` and `show` command |
| `-trashed` | Show trashed items in `list`, `show`, and `ui` |
| `-archived` | Show archived items in `list`, `show`, and `ui` |
| `-detailed` | Show every field of each entry in `list` and `show` instead of only the summary table |
| `-clipboardPrimary` | Use primary X11/Wayland selection instead of clipboard for `copy` |
| `-clear=DURATION` | Auto-clear clipboard after duration (e.g. `45s`, `0` to disable; default: `45s`) |
| `-chain` | Copy password, then press Enter to copy TOTP code (for `copy`) |
| `-field=LABEL` | Field label, type, or `notes` to extract (used with `env` and `copy`) |
| `-title=TITLE` | Title for `create`/`edit` commands |
| `-login=LOGIN` | Login/username for `create`/`edit` commands |
| `-password=PASSWORD` | Password for `create`/`edit` commands |
| `-generate` | Auto-generate a strong random password for `create`/`edit` commands |
| `-url=URL` | URL for `create`/`edit` commands |
| `-notes=NOTES` | Notes for `create`/`edit` commands |
| `-category=CATEGORY` | Category for `create`/`edit` commands (`create` only supports `login`) |
| `-force` | Skip confirmation prompts for `edit`/`trash`/`delete` commands |

TOTP fields
-----
Use `enpasscli totp <filter>` (with `-copy` or `-watch`) or `enpasscli copy -chain <filter>` for fast 2FA entry. With `-detailed`, fields of type `totp` are treated as sensitive: their secret key is never displayed by `list`, and `show` computes the current [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238) code alongside the secret key. Both bare base32 secrets and `otpauth://totp/...` URIs (honoring `period`, `digits`, and `algorithm`) are supported.

SSH Agent
-----
`enpass-cli` includes a 1Password-style SSH agent that serves SSH keys directly
from your Enpass vault(s) without private keys ever touching disk. It supports
Ed25519, ECDSA, and RSA (SHA-256/SHA-512), per-application approval prompts
(Touch ID on macOS, `SSH_ASKPASS`/`zenity`/`kdialog`/`pinentry` on Linux,
native prompts on Windows), idle auto-lock, automatic reload when your vault
changes, `.pem`/`.key` vault attachments, SSH host bookmarks, and live control
commands.

### Quick Setup

```shell
# 1. One-command setup wizard (installs auto-start service + ~/.ssh/enpass/config)
$ enpasscli ssh-setup

# 2. Generate or import SSH keys directly into your vault
$ enpasscli ssh-keygen -title="GitHub" -algo=ed25519 -tag=ssh
$ enpasscli ssh-import -title="Prod" -file=~/.ssh/id_ed25519 -tag=ssh

# 3. Sync ~/.ssh/enpass/keys/*.pub & ~/.ssh/enpass/config (avoids MaxAuthTries)
$ enpasscli ssh-sync-config

# 4. Configure Git SSH commit signing in one command
$ enpasscli ssh-git-setup "GitHub"

# 5. Inspect, reload, lock, or diagnose the agent
$ enpasscli ssh-status
$ enpasscli ssh-reload
$ enpasscli ssh-lock
$ enpasscli ssh-doctor
```

See [docs/ssh-agent.md](docs/ssh-agent.md) for full `config.toml` multi-vault
configuration, SSH Host Bookmarks, `ssh-sign` (`gpg.ssh.program`), and service
templates for macOS (`launchd`), Linux (`systemd --user`), and Windows/WSL2.

Environment Variables
-----
| Name | Description |
| :---: | --- |
| `ENPASS_CONFIG` | Path to unified `config.toml` (overrides default config discovery) |
| `ENPASS_VAULT` | Default vault path or configured vault name |
| `XDG_CONFIG_HOME` | Base directory for `~/.config/enpass-cli` on Linux/Unix |
| `XDG_RUNTIME_DIR` | Base directory for `enpass-cli/{agent,session}.sock` on Linux |
| `MASTERPW` | Vault master password (skips the interactive prompt) |
| `ENP_PIN` | PIN value when `-pin` is enabled (skips the PIN prompt) |
| `ENP_PIN_PEPPER` | Pepper mixed into the PIN-derived key |
| `ENP_PIN_ITER_COUNT` | KDF iteration count for the PIN (default: 100000; minimum: 10000) |
| `ENPASS_SESSION_SOCK` | Override the in-memory session daemon socket/pipe path |
| `ENPASS_SSH_AUTH_SOCK` | Override the SSH agent socket path used by `ssh-sign` / `ssh-status` / `ssh-doctor` |
| `SSH_ASKPASS` | External confirmation helper used by Linux `ssh-agent` prompts |
| `NO_COLOR` | Disable ANSI table styling on TTY output |

Native OS unlock is available via `-biometric` (macOS Keychain + Touch ID) and `-keyring` (macOS Keychain, Linux freedesktop Secret Service via `secret-tool`, or Windows Credential Manager). On first use, enter your vault master password once; `enpass-cli` stores the derived database key in the OS vault for subsequent passwordless unlocks.

Development
-----
```shell
# to run it from code
% go run ./cmd/... -vault=foo list

# to build it yourself
% make build
% ./enpasscli -vault=foo list
```

Testing Code
-------
```shell
$ go test -v $(go list ./... | grep -v /vendor/)
```

Using the library
-----------------
See the documentation on [pkg.go.dev](https://pkg.go.dev/github.com/hazcod/enpass-cli/pkg/enpass).
