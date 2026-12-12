# sec

[简体中文](README.zh-CN.md) · [PyPI](https://pypi.org/project/sops-sec/) · [Releases](https://github.com/ZreXoc/sec/releases) · [Agent Skill](skills/sec/SKILL.md)

**Give one command the credentials it needs without exporting them to your shell.** `sec` stores environment variables in a local YAML file encrypted with [SOPS](https://github.com/getsops/sops) and [age](https://age-encryption.org/). It works on Linux and macOS and has no third-party Python runtime dependencies.

```bash
sec run github.GH_TOKEN -- gh repo list
```

`gh` gets `GH_TOKEN`. Other keys in the store are removed from the child's inherited environment. Your shell stays unchanged. If the command prints the token, `sec run` masks it on stdout and stderr.

![Inspect two groups and run a command with just one token. The token is redacted and the unrelated key is absent.](assets/demo.gif)

[Install](#install) · [First run](#first-run) · [Existing server](#existing-server) · [Choose keys](#choose-keys) · [Manage keys](#manage-keys) · [Shell integration](#shell-integration) · [Troubleshooting](#troubleshooting) · [Security](#security)

## Install

Choose **one** installation method. The package name is `sops-sec`; the command is `sec`. Use Python 3.8+ to run it, or 3.9+ to build from Git or a source distribution.

| Install with | Install | Update |
| --- | --- | --- |
| uv | `uv tool install sops-sec` | `uv tool upgrade sops-sec` |
| pipx | `pipx install sops-sec` | `pipx upgrade sops-sec` |
| Git checkout | `git clone https://github.com/ZreXoc/sec.git && cd sec && ./install.sh` | `git pull --ff-only` in the checkout |

**Want the Agent Skill too?** The checkout installer links it by default. To install copies without a checkout, review [install.sh](install.sh), then run:

```bash
curl -fsSL https://raw.githubusercontent.com/ZreXoc/sec/main/install.sh | bash
```

This installs `~/.local/bin/sec`, `~/.local/share/sec/sec/` and `~/.agents/skills/sec/`. Put `~/.local/bin` on `PATH`. Python package installs provide the CLI only; copy [skills/sec](skills/sec/) to your agent's skills directory if needed.

<details>
<summary>Installer options, upgrades and removal</summary>

- A local checkout uses symlinks by default. Use `./install.sh --copy` for a standalone copy. Rerun the same installer to update a copy.
- For a remote install, pass options after `bash -s --`, for example `bash -s -- --ref v0.2.0 --no-skill`. `--ref` selects the source archive, not the installer script.
- `--bin-dir DIR` and `--skill-dir DIR` change the destination paths. Reuse the same paths and `XDG_DATA_HOME` with `--uninstall`. The current installer only removes recorded, unchanged files. Back up conflicting files from older untracked installs before switching.
- For package installs use `uv tool uninstall sops-sec` or `pipx uninstall sops-sec`. Removing the CLI does not revoke credentials or delete your encrypted store.

</details>

### External tools and servers without sudo

SOPS encrypts and decrypts the store. `age-keygen` creates a new identity; SOPS can use an existing age identity without the age CLI. Install both with `brew install sops age` or `sudo pacman -S sops age` where available.

**The `deps` command and download prompt are newer than PyPI 0.2.0.** For these features, use a checkout containing them. Check `sec --help` if you are unsure which build you have.

```bash
sec deps                      # show the paths in use; no downloads
sec deps install              # install only missing tools
sec deps install sops         # existing identity: install SOPS alone
sec deps install age-keygen   # new identity: install the key generator alone
```

Interactive `sec init` asks once before downloading missing tools. Enter `y` to accept; Enter alone cancels. For unattended setup, install dependencies first. Downloads use pinned GitHub releases, verified against SHA-256 digests, on Linux and macOS (x86_64 or ARM64). `sec` searches `PATH` first, then its private `~/.local/share/sec/bin/` directory. It does not change your `PATH` or overwrite existing tools.

## First run

**Starting with a new store?** Run the following in a terminal. If you already have a store, skip to [Existing server](#existing-server).

```bash
sec init
sec check
sec set demo TOKEN -m 'Local demo' -e 1h
```

At the hidden prompt, enter a disposable example such as `demo-only-123`. The value is not a command-line argument. Now inspect the scope and try redaction:

```console
$ sec ls demo
[demo]
  TOKEN  (59min)  # Local demo
$ sec run --strict demo.TOKEN -- sh -c 'echo "token=$TOKEN"'
token=[REDACTED:TOKEN]
$ sec unset demo.TOKEN
Removed demo.TOKEN
```

The remaining time varies. Single quotes keep the parent shell from expanding `$TOKEN` before `sec` runs. For real credentials, prefer tools that read the environment directly; do not echo secrets as a test.

`sec init` also creates `default.EXAMPLE_KEY`, a placeholder you can remove with `sec unset default.EXAMPLE_KEY`. **Back up your private key separately.** `sec init --force` overwrites the encrypted store and `.sops.yaml`; it is not an upgrade or repair command.

## Existing server

1. Copy `~/.config/secrets/env.sops.yaml` and `~/.config/secrets/.sops.yaml` to the server. The second file contains the SOPS recipient configuration.
2. Provision the matching age identity separately through a secure channel. Never commit `~/.config/sops/age/keys.txt` to Git.
3. Install SOPS, then check permissions and verify decryption. Do **not** initialize a new store.

```bash
chmod 600 ~/.config/secrets/env.sops.yaml ~/.config/sops/age/keys.txt
sec check
sec ls --no-decrypt
```

If the server cannot reach GitHub, provision the SOPS binary on `PATH` separately. The private downloader is optional.

## Choose keys

A **group** owns keys. A **link** lets another group use those keys without copying the values. A **target** selects what to inject. Key names must be valid environment identifiers and unique across the store. Use `group.KEY` to avoid ambiguity: a bare group name wins over a key of the same name.

| Target | Meaning |
| --- | --- |
| `github.GH_TOKEN` | One key available through `github` |
| `GH_TOKEN` | One key by its global name |
| `worker` | All direct and linked keys in `worker` |
| `worker,ops.DEPLOY_TOKEN` | Union of targets, separated by commas |
| `all` | Every stored key; avoid this for routine commands |

### Share keys across groups

```bash
sec set github GH_TOKEN -m 'GitHub CLI'
sec link worker github.GH_TOKEN
sec ls worker                  # direct entries and link definitions
sec explain worker             # resolved keys, owners, paths and expiry status
sec explain worker --json      # machine-readable; no values
sec run --strict worker -- gh repo list
```

![Link a single GitHub token into worker and inspect the resolved source with sec explain.](assets/links.gif)

`sec link worker github` inherits the entire group, **including keys added later**. Single-key links keep the scope narrow. Links follow rotation and expiration; cycles are rejected. `sec link` lists links, `sec link -d worker github.GH_TOKEN` removes one, and `sec link -d worker` clears the group's outgoing links without deleting source keys.

### Pick an execution mode

| Need | Command | Output masked? |
| --- | --- | --- |
| One script or agent command | `sec run github.GH_TOKEN -- gh repo list` | Yes |
| Refuse incomplete credentials | `sec run --strict github.GH_TOKEN -- gh repo list` | Yes |
| A program that needs the terminal directly | `sec exec github -- gh auth status` | No |
| Several commands in a disposable shell | `sec shell github` then `exit` | No |
| Variables in the current shell | `sec use github` then `sec clear` | No |

Unknown targets fail in both modes. By default `run` warns about expired keys, skips them and still launches the command. **`run --strict`** refuses to start if the selection is empty, a selected value is empty, or any selected key has expired. It cannot infer which variables an application requires: name mandatory keys explicitly. Put `--strict` **before** the target; arguments after `--` belong to the child.

## Manage keys

### Rotate, annotate and expire

```bash
sec set github GH_TOKEN                  # enter the replacement at the prompt
sec set github GH_TOKEN -e 7d            # press Enter to keep the existing value
sec set github GH_TOKEN -m 'Read only'   # same rule for a comment-only change
sec set github GH_TOKEN -e never -m ''   # clear expiry and comment on Enter
sec ls --expires-within 7d               # active keys due in the next seven days
sec ls --expired
sec unset --expired --dry-run            # preview before removing anything
```

![Find expired credentials and preview cleanup without deleting keys.](assets/expiry.gif)

- Expiration accepts durations (`12h`, `1h30min`), local dates (end of day) and ISO timestamps such as `2030-01-01T00:00:00Z`. Rotation alone preserves the old expiry. Expiration stops future injection, not a running process or the upstream credential itself.
- `sec ls --json` includes available comments and expiry metadata. `--no-decrypt` reads visible headers only. Expiry filters require decryption; `sec ls worker --expired` includes inherited keys, while an unscoped listing shows each key under its owner.
- `sec unset --expired github` removes expired keys **owned by** `github` after confirmation. Use `-y` only for intentional unattended cleanup. `sec unset github.GH_TOKEN` immediately removes one key. Deletions prune empty groups and dangling links.

### Import a file

```bash
sec import github .env --keys GH_TOKEN --strict --dry-run
sec import github .env --keys GH_TOKEN --strict
```

`import` reads `KEY=VALUE` or `export KEY=VALUE` lines from a file or `-` for stdin. It never executes shell code. Default parsing is permissive: unrecognized lines and empty values are skipped, and expressions may be stored literally. **`import --strict`** rejects unsupported or empty assignments and missing requested keys before writing. It checks the whole input, even with `--keys`.

Existing keys are skipped unless `--overwrite` is given; it only updates keys in the destination group. Import does not delete the plaintext source. Verify with `sec check` before retiring it.

### Edit or copy a value

`sec edit` opens decrypted YAML in the SOPS editor. For manual copying, `sec get -c --ttl 30 github.GH_TOKEN` schedules a best-effort clear after 30 seconds if the clipboard still matches. This does not erase clipboard history. Supported backends include Wayland (`wl-copy`, plus `wl-paste` for TTL), macOS (`pbcopy`/`pbpaste`), `xclip` and `xsel`.

`sec get --print` reveals a value on an interactive terminal only. Unlike injection, `get` warns about an expired key but still retrieves it.

## Shell integration

### Current shell or project directory

Add **one** line to your shell configuration, then open a new terminal:

```bash
eval "$(sec hook bash)"   # ~/.bashrc
# or
eval "$(sec hook zsh)"    # ~/.zshrc
```

`sec use github` exports variables to this shell and its future children. `sec clear github` unsets the chosen names. Bare `sec clear` unsets all managed names, including previously exported keys deleted from the store. It does not restore previous values. For a single task, prefer `sec run`.

For [direnv](https://direnv.net/), put `eval "$(sec env github)"` in a trusted `.envrc`, review it, then run `direnv allow`. `sec env --export` emits **plaintext shell assignments**; `sec env --unset` emits `unset` commands. Neither changes the parent shell by itself.

### Always inject credentials for a CLI

Choose one wrapper per tool. Both use direct execution **without output redaction**.

- **Interactive shell only:** use `eval "$(sec hook zsh -w gh:github.GH_TOKEN)"` instead of the plain hook. Use `bash` for Bash. Repeat `-w` for more tools.
- **Also for IDEs and cron:** `sec shim gh github.GH_TOKEN` creates a wrapper in `~/.local/bin`. That directory must precede the real `gh` on `PATH`, and `sec` must be reachable. List wrappers with `sec shim`; remove one with `sec shim -d gh`. Use `--bin-dir DIR` for another directory. Avoid `--force`: it can replace an unrelated executable.

Wrappers can fall back to the original program without scoped injection when the store or identity is unavailable. Use `sec run --strict` when the command must not proceed without credentials.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `sec` or a subcommand is missing | `type -a sec`, `sec --version`, `sec --help`. Check for an older install earlier on `PATH`. |
| Key names appear but injection fails | `sec ls` can fall back to visible headers. Run `sec check` to verify permissions, decryption, metadata and links. |
| A variable is missing | `sec explain worker` shows the selected keys and skipped expirations. Check quoting and spelling. |
| `sec use` says the hook is inactive | Load the hook in the current shell, not in a child script. |
| A program loses colors or prompts | `run` captures output through pipes. Use `exec` only if unmasked output is acceptable. |

| Setting | Default or purpose |
| --- | --- |
| `SEC_FILE` | `~/.config/secrets/env.sops.yaml`; `.sops.yaml` lives beside it |
| `SOPS_AGE_KEY_FILE` | `~/.config/sops/age/keys.txt` |
| `SOPS_AGE_KEY` | Inline age identity for SOPS; avoid storing it in shell startup files |
| `XDG_BIN_HOME` | `~/.local/bin` for the installer and shims |
| `XDG_DATA_HOME` | `~/.local/share` for copied code and private tools |

## Security

- SOPS decrypts the store before `sec` selects keys. Scoping limits what is passed to the child, not what the same OS user can read. Unmanaged environment variables remain available. Scoped children do not inherit the inline `SOPS_AGE_KEY` by default.
- `run` masks selected nonempty values, their standard percent encodings and standard Base64 representations across read boundaries in each stream. Short values can mask unrelated text. Files, process arguments, other encodings and fragments split between streams are not protected. Use a sandbox or separate account for untrusted code.
- Key names and group names are visible in the encrypted file. Comments may appear in listings. Keep secrets out of names, comments, command arguments and shell history.
- Store mutations use an advisory lock and validate staged ciphertext before replacement. External editors and sync tools do not share the lock. SOPS uses a temporary plaintext file for editor-based changes; use a private memory-backed `TMPDIR` if appropriate.

[MIT License](LICENSE)
