# Enpass SSH Agent (`enpass-cli ssh-agent`)

`enpass-cli` includes a 1Password-style, vault-backed SSH agent that serves SSH keys directly from your Enpass vault(s) without private keys ever touching disk.

## Quick Start

### 1. Save or Generate an SSH Key in Enpass

Generate a new Ed25519 key directly inside your Enpass vault (the private key never touches disk):

```shell
enpass-cli -vault=~/Documents/Enpass/Vaults/primary ssh-keygen -title="GitHub" -algo=ed25519 -tag=ssh
```

Or import an existing key file:

```shell
enpass-cli -vault=~/Documents/Enpass/Vaults/primary ssh-import -title="GitHub" -file=~/.ssh/id_ed25519 -tag=ssh
```

You can also store keys manually in Enpass in any custom sensitive field or in an item's **Notes** field (if the PEM key is passphrase-protected, store the passphrase in the item's **Password** or **Passphrase** field).

### 2. Start the SSH Agent

```shell
# macOS (with Touch ID unlock + Touch ID approval prompts)
enpass-cli -vault=~/Documents/Enpass/Vaults/primary -biometric ssh-agent

# Linux / headless
enpass-cli -vault=~/Documents/Enpass/Vaults/primary ssh-agent -tag=ssh -auto-lock=4h
```

On macOS and Linux, `ssh-agent` prints the `export SSH_AUTH_SOCK=...` line. On Windows, it listens on the standard Windows OpenSSH named pipe `\\.\pipe\openssh-ssh-agent` (stop/disable the built-in Windows `ssh-agent` service first: `Set-Service -Name ssh-agent -StartupType Disabled; Stop-Service ssh-agent`).

### 3. Configure Your SSH Client (`~/.ssh/config`)

Use `enpass-cli` for all hosts or gradually per host:

```sshconfig
Host *
    IdentityAgent ~/.enpass-cli/agent.sock
```

On macOS, the default socket path is `~/Library/Caches/enpass-cli/agent.sock`. On Linux, it defaults to `$XDG_RUNTIME_DIR/enpass-cli/agent.sock` (falling back to `~/.enpass-cli/agent.sock`).

To avoid OpenSSH's `MaxAuthTries` (6-key) limit, export `.pub` files with `enpass-cli -vault=... ssh-pub` and pair `IdentityFile` with `IdentitiesOnly yes`:

```sshconfig
Host github.com
    IdentityFile ~/.ssh/github.pub
    IdentitiesOnly yes
```

Verify loaded keys with:

```shell
ssh-add -l
```

## Multi-Vault & Key Ordering (`agent.toml`)

Create `~/.config/enpass-cli/agent.toml` (or `%LOCALAPPDATA%\enpass-cli\agent.toml` on Windows) to manage multiple vaults, control exact key offer order, and configure authorization policy:

```toml
socket = "~/.enpass-cli/agent.sock"
auto_lock = "4h"
approval = "per-app"          # "per-app" | "per-request" | "once" | "never"
approval_ttl = "until-lock"   # e.g. "1h", "4h", or "until-lock"
cache_public_keys = true

[[vaults]]
name = "Personal"
path = "~/Documents/Enpass/Vaults/primary"
unlock = "biometric"          # "biometric" | "pin" | "prompt"

[[vaults]]
name = "Work"
path = "~/Documents/Enpass/Vaults/work"
keyfile = "~/work.keyfile"
unlock = "biometric"

# Keys are offered in the exact order listed here:
[[ssh-keys]]
item = "GitHub Work"
vault = "Work"

[[ssh-keys]]
tag = "ssh"
vault = "Personal"
```

Then run `enpass-cli ssh-agent` (or `enpass-cli ssh-agent -agent-config=/path/to/agent.toml`).

## Git Commit Signing

Git 2.34+ natively signs commits via any SSH agent:

```shell
git config --global gpg.format ssh
git config --global commit.gpgsign true
git config --global user.signingkey "key::$(enpass-cli -vault=... ssh-pub 'GitHub')"
```

If you do not want to set `SSH_AUTH_SOCK` globally, point Git's `gpg.ssh.program` at a small wrapper calling `enpass-cli ssh-sign "$@"`:

```shell
#!/bin/sh
exec enpass-cli ssh-sign "$@"
```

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

Run `enpass-cli ssh-agent` on Windows (serving `\\.\pipe\openssh-ssh-agent`) and bridge it into WSL2 with `npiperelay.exe` + `socat`, or run `enpass-cli ssh-agent` directly inside WSL2 pointing at your vault directory.
