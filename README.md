enpass-cli
==========

A commandline utility for the Enpass password manager.

Installation
-----
Go get yourself a compiled binary from [the releases page](https://github.com/hazcod/enpass-cli/releases).

CLI Usage
-----
```shell
$ # set an alias to easily reuse
$ alias enp="enpasscli -vault=/my-vault-dir/ -sort"

$ # list anything containing 'twitter' (without password)
$ enp list twitter

$ # show passwords of 'enpass.com'
$ enp show enpass.com

$ # show every field of every entry matching 'github' (incl. TOTP code)
$ enp -detailed show github

$ # copy password of 'reddit.com' entry to clipboard
$ enp copy reddit.com

$ # print password of 'github.com' to stdout, useful for scripting
$ password=$(enp pass github.com)

$ # create a new entry
$ enp create -title="My Service" -login="user@example.com" -password="secret123" -url="https://example.com"

$ # edit an existing entry
$ enp edit github.com -password="newsecret"

$ # move an entry to trash
$ enp trash github.com

$ # restore an entry from trash
$ enp restore github.com

$ # permanently delete a trashed entry
$ enp delete github.com
```

Commands
-----
| Name | Description |
| :---: | --- |
| `list FILTER` | List vault entries matching FILTER without password |
| `show FILTER` | List vault entries matching FILTER with password |
| `copy FILTER` | Copy the password of a vault entry matching FILTER to the clipboard |
| `pass FILTER` | Print the password of a vault entry matching FILTER to stdout |
| `create` | Create a new entry in the vault |
| `edit FILTER` | Edit an existing entry matching FILTER |
| `trash FILTER` | Move an entry matching FILTER to the trash |
| `restore FILTER` | Restore an entry matching FILTER from the trash |
| `delete FILTER` | Permanently delete a trashed entry matching FILTER |
| `ssh-agent` | Run a 1Password-style, vault-backed SSH agent (see [docs/ssh-agent.md](docs/ssh-agent.md)) |
| `ssh-import` | Import an existing SSH private key into the vault |
| `ssh-keygen` | Generate a new SSH key directly into the vault |
| `ssh-pub [FILTER]` | Print OpenSSH public keys stored in the vault |
| `ssh-sign` | Git `gpg.ssh.program` wrapper using `enpass-cli`'s SSH agent |
| `dryrun` | Opens the vault without reading anything from it |
| `version` | Print the version |
| `help` | Print the help text |

Flags
-----
| Name | Description |
| :---: | --- |
| `-vault=PATH` | Path to your Enpass vault |
| `-keyfile=PATH` | Path to your Enpass vault keyfile |
| `-type=TYPE` | The type of your card (password, ...) |
| `-log=LEVEL` | The log level (trace, debug, info, warn, error, fatal, panic) |
| `-nonInteractive` | Disable prompts and fail instead |
| `-json` | Output as JSON to stdout |
| `-pin` | Enable Quick Unlock using a PIN |
| `-biometric` | Enable macOS biometric unlock through Keychain |
| `-and` | Combines filters with AND instead of default OR |
| `-exact` | Matches filters against the entire title/subtitle (case-insensitive) instead of as substrings |
| `-sort` | Sort the output by title and username of the `list` and `show` command |
| `-trashed` | Show trashed items in the `list` and `show` command |
| `-detailed` | Show every field of each entry in `list` and `show` instead of only the summary fields (title, login, category, label, type) |
| `-clipboardPrimary` | Use primary X selection instead of clipboard for the `copy` command |
| `-title=TITLE` | Title for `create`/`edit` commands |
| `-login=LOGIN` | Login/username for `create`/`edit` commands |
| `-password=PASSWORD` | Password for `create`/`edit` commands |
| `-url=URL` | URL for `create`/`edit` commands |
| `-notes=NOTES` | Notes for `create`/`edit` commands |
| `-category=CATEGORY` | Category for `create`/`edit` commands (default: Login) |
| `-force` | Skip confirmation prompts for `trash`/`delete` commands |

TOTP fields
-----
With `-detailed`, fields of type `totp` are treated as sensitive: their
secret key is never displayed by the `list` command and the field is masked
the same way passwords are. The `show` command computes the current
[RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238) code for the
field and prints it alongside the secret key. Both bare base32 secrets and
`otpauth://totp/...` URIs (honoring the `period`, `digits` and `algorithm`
parameters) are supported. If the stored value can't be parsed, `show`
prints `<dynamic TOTP value>` instead of a code so the user knows the field
holds a generated value rather than a static one.

SSH Agent
-----
`enpass-cli` includes a 1Password-style SSH agent that serves SSH keys directly
from your Enpass vault(s) without private keys ever touching disk. It supports
Ed25519, ECDSA, and RSA (SHA-256/SHA-512), per-application approval prompts
(Touch ID on macOS, `SSH_ASKPASS`/`zenity`/`kdialog`/`pinentry` on Linux,
native prompts on Windows), idle auto-lock, and automatic reload when your
vault changes.

### 1. Save or generate SSH keys in your vault

```shell
# generate a new Ed25519 key directly inside the vault (never touches disk)
$ enp ssh-keygen -title="GitHub" -algo=ed25519 -tag=ssh

# or import an existing private key file into the vault
$ enp ssh-import -title="GitHub" -file=~/.ssh/id_ed25519 -tag=ssh

# print OpenSSH public keys (for GitHub/GitLab or ~/.ssh/*.pub)
$ enp ssh-pub -tag=ssh
```

Keys pasted manually into Enpass (in a custom sensitive field or in **Notes**,
with an optional passphrase in the entry's **Password**/**Passphrase** field)
are also discovered automatically.

### 2. Run the SSH agent

```shell
# macOS (with Touch ID unlock and approval prompts)
$ enpasscli -vault=~/Documents/Enpass/Vaults/primary -biometric ssh-agent

# Linux / headless (filter by tag, auto-lock after 4h)
$ enpasscli -vault=/my-vault-dir/ ssh-agent -tag=ssh -auto-lock=4h

# multi-vault & explicit key ordering via ~/.config/enpass-cli/agent.toml
$ enpasscli ssh-agent
```

On macOS and Linux, the agent listens on a `0600` Unix socket and prints the
`export SSH_AUTH_SOCK=...` line. On Windows, it listens on the standard Windows
OpenSSH named pipe `\\.\pipe\openssh-ssh-agent` (stop/disable the built-in
Windows `ssh-agent` service first).

### 3. Point SSH and Git at the agent

Add `IdentityAgent` to `~/.ssh/config` (or export `SSH_AUTH_SOCK`):

```sshconfig
Host *
    IdentityAgent ~/.enpass-cli/agent.sock

# Optional: pin a specific public key per host to avoid MaxAuthTries (6-key) limits
Host github.com
    IdentityFile ~/.ssh/github.pub
    IdentitiesOnly yes
```

Verify with `ssh-add -l`. For Git commit signing:

```shell
$ git config --global gpg.format ssh
$ git config --global commit.gpgsign true
$ git config --global user.signingkey "key::$(enp ssh-pub 'GitHub')"
```

See [docs/ssh-agent.md](docs/ssh-agent.md) for `agent.toml` multi-vault
configuration, `enpass-cli ssh-sign` (`gpg.ssh.program`), and auto-start
templates for macOS (`launchd`), Linux (`systemd --user`), and Windows/WSL2.

Environment Variables
-----
| Name | Description |
| :---: | --- |
| `MASTERPW` | Vault master password (skips the interactive prompt) |
| `ENP_PIN` | PIN value when `-pin` is enabled (skips the PIN prompt) |
| `ENP_PIN_PEPPER` | Pepper mixed into the PIN-derived key |
| `ENP_PIN_ITER_COUNT` | KDF iteration count for the PIN (default: 100000) |
| `ENPASS_SSH_AUTH_SOCK` | Override the agent socket path used by `ssh-sign` |

Biometric unlock is available on macOS. On first use, run with `-biometric` and enter your vault master password; after the vault opens, enpass-cli stores the derived database key in Keychain behind Touch ID or the device passcode. Later `-biometric` runs unlock by reading that Keychain item.

Development
-----
```shell
# to run it from code
% go run ./cmd/... -vault=foo list

# to build it yourself
% make build
% ./enpass-cli -vault=foo list
```

Testing Code
-------
```shell
$ go test -v $(go list ./... | grep -v /vendor/)
```

Using the library
-----------------
See the documentation on [pkg.go.dev](https://pkg.go.dev/github.com/hazcod/enpass-cli/pkg/enpass).
