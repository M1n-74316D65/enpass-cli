---
name: enpass-ssh-agent
description: Configures and operates enpasscli as a vault-backed SSH agent with Touch ID / biometric or OS keyring approval, vault-stored ssh:// host bookmarks, Git SSH commit signing, key migration, and Enpass-backed environment variables / secret injection. Use whenever the user mentions enpasscli ssh-agent, ssh-setup, ssh-sync-config, ssh-git-setup, ssh-import, ssh-keygen, enpass:// secret references, enpasscli env/read/run/inject, setting up shell env vars or API keys from Enpass, migrating SSH keys from Proton Pass or files to Enpass, or troubleshooting SSH_AUTH_SOCK, Git SSH signing, or macOS TCC/launchd permissions for Enpass.
---

# Enpass SSH Agent (`enpasscli`)

Configure and run `enpasscli` as a 1Password-style, vault-backed SSH agent that serves keys directly from Enpass vaults without writing unencrypted private keys to disk.

## Requirements and safety

- Build or install `enpasscli` with `CGO_ENABLED=1` (required for SQLCipher, macOS Touch ID / Keychain, and OS peer-PID verification).
- Never print private keys, passphrases, vault master passwords, PINs, or hidden fields to stdout, logs, shell history, or agent conversations.
- Stream private keys from other tools using process substitution (`-file <(...)`) rather than writing temporary key files to disk.
- Run `enpasscli unlock` once before batch operations so the session daemon caches the derived database key in RAM and avoids repeated unlock prompts.
- Create `0600` backups before editing `~/.zshrc` or `~/.ssh/config`, and verify routing with `enpasscli ssh-doctor` and `ssh -G <host>` before disabling an existing SSH agent.

## Install and configure

1. Install with CGO enabled and verify the binary:

```sh
CGO_ENABLED=1 go install ./cmd/enpasscli
enpasscli version
```

2. Initialize vault configuration, install the OS service, and sync OpenSSH config:

```sh
enpasscli init               # discovers vaults and writes ~/.config/enpass-cli/config.toml
enpasscli ssh-setup          # installs launchd/systemd service & prepends Include in ~/.ssh/config
enpasscli ssh-sync-config    # exports 0600 .pub stubs & host rules to ~/.ssh/enpass/
```

3. Start the platform service:

```sh
# macOS (launchd Aqua session for Touch ID)
launchctl load -w "$HOME/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist"

# Linux (systemd user unit)
systemctl --user daemon-reload && systemctl --user enable --now enpass-ssh-agent.service
```

On Windows, stop and disable the built-in OpenSSH agent (`Set-Service -Name ssh-agent -StartupType Disabled; Stop-Service ssh-agent`) and launch `enpasscli ssh-agent` via logon task on `\\.\pipe\openssh-ssh-agent`.

### Managed files

| Path | Purpose |
|------|---------|
| `~/.config/enpass-cli/config.toml` | Vault paths, unlock modes, `[ssh-agent]` policy, optional `[[ssh-keys]]` rules |
| `~/.ssh/enpass/config` | Generated per-host `IdentityFile` + `IdentitiesOnly yes` and default `IdentityAgent` |
| `~/.ssh/enpass/keys/*.pub` | `0600` public key stubs matched via `IdentityFile` |
| `~/.ssh/config` | Top-level `Include ~/.ssh/enpass/config` |
| `~/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist` | macOS `launchd` Aqua service (`ThrottleInterval=30`) |
| `~/Library/Caches/enpass-cli/ssh-agent.log` | macOS `launchd` stdout/stderr log |
| `~/.config/systemd/user/enpass-ssh-agent.service` | Linux user service unit |

## Key management and vault-stored bookmarks

Store host and user metadata inside Enpass items (like 1Password) so bookmarks sync with the vault instead of duplicating them in `config.toml`:

```sh
# Generate a new Ed25519 key directly inside the vault with a bookmark URL
enpasscli ssh-keygen -title="GitHub" -algo=ed25519 -url="ssh://git@github.com" -tag=ssh

# Import an existing PEM key and bind a host/user URL (supports wildcards)
enpasscli ssh-import -title="WildcardHost" -file=~/.ssh/id_ed25519 -url="ssh://alice@*.example.com" -tag=ssh
```

To attach or update the URL on an existing SSH key item without colliding with regular login entries that share the same title, target the item by its `SHA256:` fingerprint (stored in `subtitle`):

```sh
enpasscli edit -url="ssh://git@github.com" "SHA256:<fingerprint>"
enpasscli ssh-sync-config
```

- URL-derived bookmarks (`ssh://user@host[:port]`) emit `Host` and `User`/`Port` without a `HostName` line, so wildcard patterns (`*.example.com`) and explicit `~/.ssh/config` overrides (for example, `Host github.com` -> `HostName ssh.github.com` / `Port 443`) remain intact.
- Keep `[[ssh-keys]]` rules in `config.toml` only when you need custom key offer order or aliases not stored in the vault.
- List vault public keys and refresh a running agent after edits:

```sh
enpasscli ssh-pub
enpasscli ssh-reload
```

## Migrate keys from Proton Pass (zero disk writes)

Stream private keys in memory with `zsh` process substitution (`<(...)`) while deduplicating by SHA-256 fingerprint:

```zsh
set -euo pipefail
enpasscli unlock
existing_fps=$(enpasscli ssh-pub | ssh-keygen -lf - 2>/dev/null | awk '{print $2}' || true)
items_json=$(pass-cli item list --vault-name "SSH-Keys" --output json)

print -r -- "$items_json" | jq -r '.items[] | select(.state == "Active") | [.id, .title] | @tsv' |
while IFS=$'\t' read -r id title; do
  item_json=$(pass-cli item view --vault-name "SSH-Keys" --item-id "$id" --output json)
  fp=$(print -r -- "$item_json" | jq -r '.item.content.content.SshKey.public_key' | ssh-keygen -lf - | awk '{print $2}')
  if print -r -- "$existing_fps" | grep -qxF "$fp"; then
    continue
  fi
  enpasscli -nonInteractive ssh-import -title "$title" -tag "ssh" \
    -notes "Imported from Proton Pass" \
    -file <(print -r -- "$item_json" | jq -r '.item.content.content.SshKey.private_key') >/dev/null
  existing_fps="$existing_fps"$'\n'"$fp"
done
```

Attach `ssh://user@host` URLs via `enpasscli edit -url=... "SHA256:<fp>"`, run `enpasscli ssh-sync-config`, and verify `ssh -G <host>` and `ssh -T <host>` before retiring the Proton Pass agent.

## Git SSH commit signing

Configure Git to sign commits through the Enpass SSH agent and verify locally with `allowed_signers`:

```sh
enpasscli ssh-git-setup "GitHub"          # writes ~/.ssh/enpass/{allowed_signers,ssh-sign.sh}
git log -1 --show-signature                # verify Good "git" signature
```

`ssh-git-setup` sets `gpg.format=ssh`, `commit.gpgsign=true`, `user.signingkey`, `gpg.ssh.program`, and `gpg.ssh.allowedSignersFile`.

## Service management, shell integration, and pitfalls

Inspect live agent status, signing audit events, and diagnostics:

```sh
enpasscli ssh-doctor
enpasscli ssh-status
enpasscli ssh-ui
enpasscli ssh-reload
enpasscli ssh-lock
enpasscli status
enpasscli lock
```

### Non-blocking shell integration (`bash`, `zsh`, `fish`, `powershell`, `nushell`)

For new setups or multi-shell environments, generate `SSH_AUTH_SOCK`, tab completions, and `enpass-env` in one line with `enpasscli shell-init <shell>` (or `-install` / `-uninstall`). For manual LaunchAgent probing in `~/.zshrc`, tools (`ssh-add`, `scp`, `git`, CLI wrappers) that ignore `~/.ssh/config` `IdentityAgent` can probe the socket without blocking interactive shell startup:

```zsh
_enpass_sock="$HOME/Library/Caches/enpass-cli/agent.sock"
if [[ -S "$_enpass_sock" ]] && { SSH_AUTH_SOCK="$_enpass_sock" ssh-add -l >/dev/null 2>&1; (( $? != 2 )); }; then
    export SSH_AUTH_SOCK="$_enpass_sock"
else
    {
        launchctl kickstart -k "gui/$(id -u)/com.enpass-cli.ssh-agent" 2>/dev/null \
            || launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.enpass-cli.ssh-agent.plist" 2>/dev/null
    } >/dev/null 2>&1 &!
fi
unset _enpass_sock
```

### Common pitfalls

- **macOS Full Disk Access (TCC) on App Container vaults**: A vault under `~/Library/Containers/in.sinew.Enpass-Desktop.App/...` works inside a terminal that has Full Disk Access, but `launchd`-spawned `enpasscli` fails with `operation not permitted` / `deny file-read-data`. Grant **Full Disk Access** (`System Settings -> Privacy & Security -> Full Disk Access`) to the exact `enpasscli` binary path, or move the Enpass vault outside `~/Library/Containers/`. Rebuilding or reinstalling an ad-hoc signed `enpasscli` binary can invalidate its TCC approval and require re-toggling Full Disk Access.
- **Coexisting SSH agents**: `Include ~/.ssh/enpass/config` is placed at the top of `~/.ssh/config` (OpenSSH first-match-wins). Verify effective resolution with `ssh -G <user@host> | grep -iE '^(hostname|port|user|identityfile|identityagent|identitiesonly) '`. To uninstall `enpasscli`'s service and include file cleanly, run `enpasscli ssh-setup --uninstall`.
- **Log rotation**: `launchd` appends to `~/Library/Caches/enpass-cli/ssh-agent.log` without rotation; inspect with `tail` and truncate occasionally.

## Scoped application secrets and environment variables (`enpass://`)

1. **Child-process injection (preferred)** — avoid putting long-lived secrets in global shell environments:

```sh
# .env.tpl contains references, not plaintext secrets:
# EXAMPLE_API_KEY=enpass:///Example Service/API Key
enpasscli run --env-file=.env.tpl -- ./my-app     # masks secret values on stdout/stderr
enpasscli inject -i config.tpl -o config.yaml      # renders {{ enpass://... }} (0600 output)
```

2. **Discover exact item titles and field labels without printing secrets**:

```sh
enpasscli -json -detailed list "Example Service" |
  jq '[.[] | {title, fields: [(.fields // [])[] | {type, label, sensitive}]}]'
```

3. **One-off command or current-shell export**:

```sh
# Scoped to a single command:
if secret=$(enpasscli -nonInteractive read "enpass:///Example Service/API Key"); then
  EXAMPLE_API_KEY="$secret" ./my-app
  unset secret
fi

# Or export into the current shell session:
eval "$(enpasscli env EXAMPLE_API_KEY="Example Service" -field="API Key")"
```

4. **Persistent shell env vars (`~/.zshenv` + `~/.zshrc` `0600` cache)**:

Never call `enpasscli read` directly inside `~/.zshenv`: `.zshenv` runs on every non-interactive script and would stall or fail on unlock prompts. Instead, source a `0600` cache file in `~/.zshenv` and refresh it atomically in the background from `~/.zshrc` (at most once per hour) **only when `enpasscli status` reports an unlocked session daemon**:

```zsh
# ~/.zshenv
if [[ -z "$EXAMPLE_API_KEY" ]]; then
  _enp_keys_cache="${XDG_CACHE_HOME:-$HOME/.cache}/enpass-cli/api_keys"
  [[ -s "$_enp_keys_cache" ]] && source "$_enp_keys_cache"
  unset _enp_keys_cache
fi
```

```zsh
# ~/.zshrc
(( $+commands[enpasscli] )) && {
    _enp_cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/enpass-cli"
    _enp_keys_cache="$_enp_cache_dir/api_keys"
    [[ -d "$_enp_cache_dir" ]] || { mkdir -p "$_enp_cache_dir"; chmod 700 "$_enp_cache_dir"; }

    _enp_unlocked_re='^Session daemon: running \([1-9][0-9]* unlocked vault\(s\)\)$'
    if [[ -s "$_enp_keys_cache" ]]; then
        chmod 600 "$_enp_keys_cache" 2>/dev/null
        source "$_enp_keys_cache"
        if (( $(date +%s) - $(stat -f %m "$_enp_keys_cache" 2>/dev/null || echo 0) > 3600 )) &&
           enpasscli status 2>/dev/null | grep -qE "$_enp_unlocked_re"; then
            nohup zsh -c '
                cache="'"$_enp_keys_cache"'"
                k1=$(enpasscli -nonInteractive read "enpass:///Example Service/API Key" 2>/dev/null)
                if [[ -n "$k1" ]]; then
                    tmp="$cache.tmp.$$"
                    ( umask 077 && printf "export EXAMPLE_API_KEY=%q\n" "$k1" > "$tmp" ) &&
                        mv -f "$tmp" "$cache"
                fi
            ' >/dev/null 2>&1 &!
        fi
    elif enpasscli status 2>/dev/null | grep -qE "$_enp_unlocked_re"; then
        if _enp_k1=$(enpasscli -nonInteractive read 'enpass:///Example Service/API Key' 2>/dev/null) && [[ -n "$_enp_k1" ]]; then
            export EXAMPLE_API_KEY="$_enp_k1"
            _enp_tmp="$_enp_keys_cache.tmp.$$"
            ( umask 077 && printf 'export EXAMPLE_API_KEY=%q\n' "$_enp_k1" > "$_enp_tmp" ) &&
                mv -f "$_enp_tmp" "$_enp_keys_cache"
        fi
        unset _enp_k1 _enp_tmp
    fi
    unset _enp_cache_dir _enp_keys_cache _enp_unlocked_re
}
```

Verify the cache in a clean shell without printing secret values:

```zsh
zsh -n ~/.zshenv ~/.zshrc
env -i HOME="$HOME" PATH="$PATH" zsh -c 'source ~/.zshenv && echo "EXAMPLE_API_KEY=${EXAMPLE_API_KEY:+SET}"'
```
