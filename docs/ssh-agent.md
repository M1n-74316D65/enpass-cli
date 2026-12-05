# Enpass SSH Agent (`enpasscli ssh-agent`)

`enpass-cli` includes a 1Password-style, vault-backed SSH agent that serves SSH keys directly from your Enpass vault(s) without private keys ever touching disk.

## One-Command Setup (`ssh-setup`)

For most users, run:

```shell
enpasscli ssh-setup
```

The wizard installs the platform auto-start service (`launchd` on macOS, `systemd --user` on Linux), initializes `~/.ssh/enpass/config` (if not already present), and adds a top-level `Include ~/.ssh/enpass/config` to `~/.ssh/config`. Afterward, run `enpasscli ssh-sync-config` to export `.pub` keys and host bookmarks from your vault(s).

## Quick Start (Manual)

### 1. Save or Generate an SSH Key in Enpass

Generate a new Ed25519 key directly inside your Enpass vault (the private key never touches disk):

```shell
enpasscli -vault=~/Documents/Enpass/Vaults/primary ssh-keygen -title="GitHub" -algo=ed25519 -tag=ssh
```

Or import an existing key file:

```shell
enpasscli -vault=~/Documents/Enpass/Vaults/primary ssh-import -title="GitHub" -file=~/.ssh/id_ed25519 -tag=ssh
```

You can also store keys manually in Enpass in any custom sensitive field, in an item's **Notes** field, or as a vault **attachment** (`.pem`, `.key`, `id_ed25519`, `id_rsa`, etc.). If the PEM key is passphrase-protected, store the passphrase in the item's **Password** or **Passphrase** field.

### 2. Start the SSH Agent

```shell
# macOS (with Touch ID unlock + Touch ID approval prompts)
enpasscli -vault=~/Documents/Enpass/Vaults/primary -biometric ssh-agent

# Linux / headless (or OS keyring via -keyring)
enpasscli -vault=~/Documents/Enpass/Vaults/primary ssh-agent -tag=ssh -auto-lock=4h

# Using unified ~/.config/enpass-cli/config.toml (or legacy agent.toml)
enpasscli ssh-agent
```

On macOS and Linux, `ssh-agent` prints the `export SSH_AUTH_SOCK=...` line (defaulting to `~/Library/Caches/enpass-cli/agent.sock` on macOS and `$XDG_RUNTIME_DIR/enpass-cli/agent.sock` or `~/.enpass-cli/agent.sock` on Linux). On Windows, it listens on the standard Windows OpenSSH named pipe `\\.\pipe\openssh-ssh-agent` (stop/disable the built-in Windows `ssh-agent` service first: `Set-Service -Name ssh-agent -StartupType Disabled; Stop-Service ssh-agent`).

### 3. Sync SSH Config & Host Bookmarks (`ssh-sync-config`)

Avoid OpenSSH's `MaxAuthTries` (6-key) limit and hand-editing `~/.ssh/config` by running:

```shell
enpasscli ssh-sync-config
```

This command:
1. Exports each matching vault key's public key to `~/.ssh/enpass/keys/<slug>.pub`.
2. Generates `~/.ssh/enpass/config` with `IdentityAgent` and per-host `IdentityFile` + `IdentitiesOnly yes` blocks (from `[[ssh-keys]]` rules in `config.toml` or `ssh://user@host:port` / `Hostname` / `User` / `Port` fields on Enpass items).
3. Idempotently prepends `Include ~/.ssh/enpass/config` to `~/.ssh/config`.

Verify loaded keys with:

```shell
ssh-add -l
```

## Shell Integration (`shell-init`)

Configure `SSH_AUTH_SOCK`, tab completions, and the `enpass-env` helper in one line:

```shell
# bash (~/.bashrc)
eval "$(enpasscli shell-init bash)"

# zsh (~/.zshrc)
eval "$(enpasscli shell-init zsh)"

# fish (~/.config/fish/config.fish)
enpasscli shell-init fish | source

# PowerShell ($PROFILE)
Invoke-Expression (& enpasscli shell-init powershell | Out-String)

# Nushell
enpasscli shell-init nushell | save -f ~/.cache/enpass-cli/init.nu
```

Or run `enpasscli shell-init <shell> -install` (pass `-keybindings` for `Alt-P`/`Alt-S` TUI shortcuts, `-uninstall` to remove cleanly).

## Multi-Vault, Key Ordering & Bookmarks (`config.toml`)

Use `~/.config/enpass-cli/config.toml` (or legacy `~/.config/enpass-cli/agent.toml`; `%LOCALAPPDATA%\enpass-cli\config.toml` on Windows) to manage multiple vaults, control exact key offer order, pin host bookmarks, and configure authorization policy:

```toml
default_vault = "Personal"

[ssh-agent]
socket = "~/.enpass-cli/agent.sock"
auto_lock = "4h"
approval = "per-app"          # "per-app" | "per-request" | "once" | "never"
approval_ttl = "until-lock"   # e.g. "1h", "4h", or "until-lock"
cache_public_keys = true

[[vaults]]
name = "Personal"
path = "~/Documents/Enpass/Vaults/primary"
unlock = "biometric"          # "biometric" | "keyring" | "pin" | "prompt"

[[vaults]]
name = "Work"
path = "~/Documents/Enpass/Vaults/work"
keyfile = "~/work.keyfile"
unlock = "keyring"

# Keys are offered in the exact order listed here, with optional host bookmarks
# (selectors: item, vault, tag, category; bookmarks: hosts, hostname, user, port):
[[ssh-keys]]
item = "GitHub Work"
vault = "Work"
hosts = ["github.com"]
hostname = "github.com"
user = "git"
port = 22

[[ssh-keys]]
tag = "ssh"
vault = "Personal"
category = "login"
```

Then run `enpasscli ssh-agent` (or `enpasscli -config=/path/to/config.toml ssh-agent`).

## Live Agent Control & Diagnostics

Every running `enpasscli ssh-agent` also opens a `0600` peer-UID-verified control socket (`<base>-ctl.sock` in the same directory as the agent socket on Unix, e.g. `agent-ctl.sock`, or `\\.\pipe\enpass-cli-agent-ctl` on Windows):

```shell
# Show lock state, loaded keys, uptime, and last 20 signing requests (audit log)
enpasscli ssh-status
enpasscli -json ssh-status

# Force immediate reload of keys from vaults
enpasscli ssh-reload

# Immediately lock the agent and zero key material in memory
enpasscli ssh-lock

# Run full diagnostic checklist (socket, perms, SSH_AUTH_SOCK, ~/.ssh/config, Git signing)
enpasscli ssh-doctor

# Launch interactive SSH agent monitor & control TUI
enpasscli ssh-ui
```

## Git Commit Signing (`ssh-git-setup`)

Configure Git 2.34+ SSH commit signing in one command:

```shell
enpasscli ssh-git-setup "GitHub"                # global Git config
enpasscli ssh-git-setup -local "GitHub Work"    # current repository only
```

This configures `gpg.format = ssh`, `commit.gpgsign = true`, `user.signingkey`, `gpg.ssh.allowedSignersFile` (`~/.ssh/enpass/allowed_signers`), and a `~/.ssh/enpass/ssh-sign.sh` `gpg.ssh.program` wrapper so Git signs even when `SSH_AUTH_SOCK` is not exported globally.

## Auto-Start Service Templates

### macOS (`~/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist`)

> **Important:** `LimitLoadToSessionType` must be set to `Aqua` so macOS Touch ID (`LocalAuthentication`) dialogs can be displayed.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.enpass-cli.ssh-agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/enpasscli</string>
        <string>ssh-agent</string>
    </array>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
```

### Linux (`~/.config/systemd/user/enpass-ssh-agent.service`)

```ini
[Unit]
Description=enpass-cli SSH Agent

[Service]
ExecStart=/usr/local/bin/enpasscli ssh-agent
Restart=on-failure

[Install]
WantedBy=default.target
```

### WSL2

Run `enpasscli ssh-agent` on Windows (serving `\\.\pipe\openssh-ssh-agent`) and bridge it into WSL2 with `npiperelay.exe` + `socat`, or run `enpasscli ssh-agent` directly inside WSL2 pointing at your vault directory.
