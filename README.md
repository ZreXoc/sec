# sec

A minimal, zero-dependency Python wrapper around [`sops`](https://github.com/getsops/sops) + [`age`](https://github.com/FiloSottile/age) for scoped secret injection, automatic output redaction, and AI agent workflows.

## Features

- **Encrypted at rest, grouped in YAML**: Secrets live in `~/.config/secrets/env.sops.yaml` encrypted with `age`.
- **Safe discovery (`sec ls`)**: Lists groups, variable names, and comments without printing secret values.
- **Scoped injection + redaction (`sec run`)**: Injects only selected groups/keys, strips unrelated managed secrets from the child environment, and redacts raw, URL-encoded, and Base64 forms from `stdout`/`stderr` across chunk boundaries.
- **Immediate rotation**: Updating a secret takes effect on the next command or agent launch with no shell restart.
- **Zero Python dependencies**: Pure Python 3 standard library (`install.sh` symlinks a single executable and an Agent `SKILL.md`).

## Requirements

- Python 3.8+
- `sops`
- `age` (`age-keygen`) for keypair generation
- Optional clipboard helper for `sec get -c`: `wl-copy`, `pbcopy`, `xclip`, or `xsel`
- Optional `direnv` for directory-scoped `.envrc` loading

## Install

```bash
git clone https://github.com/ZreXoc/sec.git
cd sec
./install.sh
```

Options: `./install.sh --copy`, `--bin-dir DIR`, `--skill-dir DIR`, `--no-skill`, `--uninstall`.

## Quick Start

```bash
# 1. Generate ~/.config/sops/age/keys.txt, .sops.yaml, and starter env.sops.yaml
sec init

# 2. Add or rotate keys (interactive hidden prompt or stdin)
sec set llm OPENAI_API_KEY
sec set github GH_TOKEN

# 3. Inspect configured groups and keys
sec ls

# 4. Run a command with only the `github` group injected
sec run github -- sh -c 'curl -fsSL -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/user'

# 5. Validate file permissions and encryption integrity
sec check
```

## Commands

| Command | Purpose |
| --- | --- |
| `sec init [--force]` | Create `age` keypair, `.sops.yaml`, and starter encrypted file |
| `sec ls [group] [--json] [--no-decrypt]` | List groups, key names, and comments |
| `sec set <group> <KEY>` | Add or rotate a key (hidden prompt or stdin) |
| `sec unset <group> <KEY>` | Remove a key (and empty parent group) |
| `sec edit` | Edit encrypted YAML in `$EDITOR` via `sops` |
| `sec get -c <KEY \| group.KEY>` | Copy a secret to the clipboard (`--print` for TTY stdout) |
| `sec run <targets> -- <cmd...>` | Inject selected keys, scrub others, and redact `stdout`/`stderr` |
| `sec exec <targets> -- <cmd...>` | Direct `execvpe` passthrough with scoped keys (for TUI/wrappers) |
| `sec env [--export \| --unset] [targets]` | Print `export`/`unset` lines for `eval "$(...)"` (bare form restricted to `direnv` `.envrc`) |
| `sec hook <zsh \| bash>` | Print shell wrapper enabling `sec use` and `sec clear` |
| `sec use <targets>` | Export selected targets into current shell (with shell hook) |
| `sec clear [targets]` | Unset exported targets from current shell (with shell hook) |
| `sec shell <targets>` | Spawn a subshell with selected keys injected (`SEC_SHELL` set) |
| `sec check` | Verify `0600` permissions, decryption, and metadata consistency |

`<targets>` accepts comma-separated entries: `<group>`, `<KEY>`, `<group>.<KEY>`, or `all`.

## Usage Patterns

### AI Agents & Scripts

```bash
sec ls
sec run ops -- sh -c 'deploy --token "$DEPLOY_KEY"'
```

Wrap commands that read `$VAR` inside `sh -c '...'` with single quotes so variable expansion happens in the child process after `sec run` injects the secret.

### Transparent CLI Shims

Place a wrapper script (see [`examples/wrapper.sh.example`](examples/wrapper.sh.example)) in `~/.local/bin/<tool>` ahead of the real binary in `$PATH`. Each invocation dynamically resolves its scoped keys via `sec exec` without exporting secrets globally.

### Temporary Shell Export

Add the shell hook to `~/.zshrc` or `~/.bashrc` once:

```bash
eval "$(sec hook zsh)"   # or: eval "$(sec hook bash)"
```

Then export and clear keys directly in your current shell:

```bash
sec use ops          # exports `ops` keys into current shell
sec clear            # unsets all sec-managed keys from current shell
```

Without the hook, use explicit `eval` or a disposable subshell:

```bash
eval "$(sec env --export ops)"
eval "$(sec env --unset ops)"

sec shell ops        # exit or Ctrl-D discards injected vars
```

### Project-Scoped `direnv`

Add [`examples/envrc.example`](examples/envrc.example) as `.envrc` in a project directory and run `direnv allow`:

```bash
eval "$(sec env llm)"
```

### Multi-Machine Sync

Sync `~/.config/secrets/.sops.yaml` and `~/.config/secrets/env.sops.yaml` with your dotfiles repository. Keep `~/.config/sops/age/keys.txt` excluded (`.gitignore`, etc.) and back it up in a password manager.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `SEC_FILE` | `~/.config/secrets/env.sops.yaml` | Path to encrypted YAML store |
| `SOPS_AGE_KEY_FILE` | `~/.config/sops/age/keys.txt` | Path to `age` private key file |
| `SOPS_AGE_KEY` | — | Inline `age` identity passed through to `sops` |

## Agent Skill

`./install.sh` installs [`skills/sec/SKILL.md`](skills/sec/SKILL.md) to `~/.agents/skills/sec`.

## License

[MIT](LICENSE)
