# sec

[中文](README.zh-CN.md)

Keep API keys encrypted (`sops` + `age`) instead of plaintext `.zshenv` or `.env`.
Inject only what a command needs, scrub unrelated secrets, and redact leaked output.

![sec demo](assets/demo.gif)

```console
$ sec ls
[llm]
  OPENAI_API_KEY    # OpenAI API
  DEEPSEEK_API_KEY  # DeepSeek API

[ops]
  DEPLOY_TOKEN      # Production deploy key

$ sec run ops -- sh -c 'echo "token=$DEPLOY_TOKEN"'
token=[REDACTED:DEPLOY_TOKEN]

$ sec shim codex llm          # codex loads `llm` at launch; no shell restart on rotation
$ sec use ops && sec clear    # temporary export into current shell, then unset
```

## Install

### One-line install (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/ZreXoc/sec/main/install.sh | bash
```

Installs `sec` to `~/.local/bin/sec`, package files to `~/.local/share/sec/sec`, and the agent skill to `~/.agents/skills/sec`. Pass options after `bash -s --`:

```bash
curl -fsSL https://raw.githubusercontent.com/ZreXoc/sec/main/install.sh | bash -s -- --ref v0.1.0 --no-skill
curl -fsSL https://raw.githubusercontent.com/ZreXoc/sec/main/install.sh | bash -s -- --uninstall
```

The installer requires `python3`. Upgrades and uninstall only replace or remove recorded, unchanged files. Move legacy installations without an ownership record to a backup first. Reuse the original custom paths and `XDG_DATA_HOME` when uninstalling.

### PyPI / Git package install

```bash
uv tool install sops-sec
# or
pipx install sops-sec
```

Or install directly from Git: `uv tool install git+https://github.com/ZreXoc/sec`.

### Git + symlink (for local development)

```bash
git clone https://github.com/ZreXoc/sec.git
cd sec
./install.sh
```

Options: `--copy`, `--bin-dir DIR`, `--skill-dir DIR`, `--ref REF`, `--no-skill`, `--uninstall`.

### Agent Skill

`./install.sh` symlinks `skills/sec` to `~/.agents/skills/sec`. Link it into other agent directories if needed:

```bash
ln -sfn ~/.agents/skills/sec ~/.claude/skills/sec
ln -sfn ~/.agents/skills/sec ~/.codex/skills/sec
```

## Quick Start

```bash
# 1. Generate ~/.config/sops/age/keys.txt, .sops.yaml, and starter env.sops.yaml
sec init

# 2. Import an existing .env / shell file or set keys individually
sec import llm .env --dry-run
sec import llm .env
sec set github GH_TOKEN -m "GitHub PAT"
sec set temp TEMP_KEY -e 12h -m "Trial token"

# 3. Inspect configured groups and keys
sec ls

# 4. Run a command with only the `github` group injected
sec run github -- sh -c 'curl -fsSL -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/user'

# 5. Validate file permissions and encryption integrity
sec check
```

## Usage

### AI Agents & Scripts

```bash
sec ls
sec run ops -- sh -c 'deploy --token "$DEPLOY_KEY"'
```

Wrap commands that read `$VAR` inside `sh -c '...'` with single quotes so variable expansion happens in the child process after `sec run` injects the secret.

### Preview scope and expiration

```bash
sec explain worker --json          # names, sources, link paths and status, never values
sec ls --expired
sec ls worker --expires-within 7d  # still active, including inherited keys
sec run --strict worker -- my-agent
sec import --strict ops .env --dry-run
```

Expiry filters require decryption. They list direct owners across the store or expand links for a specified group. `run --strict` refuses to start on an empty selection, empty values or expired keys. By default expired keys are skipped. `import --strict` accepts simple, single-line literal assignments and rejects unsupported syntax, empty values and missing requested keys before writing. It never evaluates shell expressions.

### Composite Groups (`sec link`)

Share individual keys or whole groups across scopes without duplicating values:

```bash
sec link worker app.SEARCH_API_KEY      # link one key (or bare KEY) into worker
sec link worker llm                      # inherit another group recursively
sec ls worker                            # view linked targets and expiry/comments
sec run worker -- my-agent               # injects resolved targets automatically
sec link -d worker app.SEARCH_API_KEY    # remove a link (-d worker clears all)
```

### CLI Shims & Shell Wrappers

Wrap a CLI via `$PATH` by generating an executable shim in `~/.local/bin/<tool>` (placed ahead of the real binary). When invoked, the shim resolves the real binary further down `$PATH`, decrypts and injects only `<targets>` (scrubbing unrelated managed keys), and `exec`s into it — working in both interactive shells and non-interactive runners:

```bash
sec shim codex llm            # wrap codex in ~/.local/bin with llm keys
sec shim                      # list shims
sec shim -d codex             # remove shim
```

Or wrap commands purely in memory as shell functions in `~/.zshrc` / `~/.bashrc` (no extra files on disk; interactive shells only). Each generated function resolves the real binary via `whence -p` (`zsh`) or `type -P` (`bash`) and dispatches through `sec exec` (falling back to the bare binary if no encrypted store is present):

```bash
eval "$(sec hook zsh -w codex:llm)"
```

### Temporary Shell Export

Add the shell hook to `~/.zshrc` or `~/.bashrc`:

```bash
eval "$(sec hook zsh)"   # or: eval "$(sec hook bash)"
```

Then export and clear keys in the current shell:

```bash
sec use ops
sec clear
```

Or spawn a disposable subshell:

```bash
sec shell ops
```

### Project-Scoped `direnv`

Put [`examples/envrc.example`](examples/envrc.example) in a project `.envrc` and run `direnv allow`:

```bash
eval "$(sec env llm)"
```

### Multi-Machine Sync

Sync `~/.config/secrets/.sops.yaml` and `~/.config/secrets/env.sops.yaml` via your dotfiles repository. Exclude `~/.config/sops/age/keys.txt` from Git and back it up in a password manager.

## Commands

| Command | Purpose |
| --- | --- |
| `sec init [--force]` | Create `age` keypair, `.sops.yaml`, and starter encrypted file |
| `sec ls [group] [--json] [--no-decrypt] [--expired \| --expires-within TIME]` | List groups, key names, and comments |
| `sec explain <targets> [--json]` | Preview selected and skipped keys and their sources |
| `sec set <group> <KEY> [-m "comment"] [-e TIME]` | Add or rotate a key, comment, or expiry (`sec ls` shows `(11h59min)` / `(expired)`; expired keys stay stored but are skipped during env injection) |
| `sec unset <group> <KEY> \| --expired [group] [--dry-run] [-y]` | Remove one key (or `group.KEY`) or batch-prune expired keys and clean empty groups/links |
| `sec link [<group> [<targets...>]] \| -d <group> [<targets...>]` | Link keys or groups into a composite group without duplicating values |
| `sec import <group> <file> [--keys K1,K2] [--dry-run] [--overwrite] [--strict]` | Bulk import `KEY=VALUE` lines from a file or stdin |
| `sec edit` | Edit encrypted YAML in `$EDITOR` via `sops` |
| `sec get -c [--ttl N] <KEY \| group.KEY>` | Copy secret to clipboard, optionally clearing after `N` seconds |
| `sec run [--strict] <targets> -- <cmd...>` | Inject selected keys, scrub others, and redact `stdout`/`stderr` |
| `sec exec <targets> -- <cmd...>` | Direct `execvpe` passthrough with scoped keys |
| `sec shim [<tool> <targets> \| -d <tool>]` | Wrap CLIs in `~/.local/bin` so they `exec` the real binary with scoped keys |
| `sec env [--export \| --unset] [targets]` | Print `export`/`unset` lines for `eval "$(...)"` (bare form restricted to `direnv` `.envrc`) |
| `sec hook <zsh \| bash> [-w TOOL:TARGETS]` | Print shell wrapper (`sec use`/`sec clear`), completions, and optional tool functions |
| `sec use <targets>` | Export targets into current shell (requires `sec hook`) |
| `sec clear [targets]` | Unset targets from current shell (requires `sec hook`) |
| `sec shell <targets>` | Spawn a subshell with selected keys injected (`SEC_SHELL` set) |
| `sec check` | Verify `0600` permissions, decryption, and metadata consistency |

`<targets>` accepts comma-separated entries: `<group>`, `<KEY>`, `<group>.<KEY>`, or `all`.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `SEC_FILE` | `~/.config/secrets/env.sops.yaml` | Path to encrypted YAML store |
| `SOPS_AGE_KEY_FILE` | `~/.config/sops/age/keys.txt` | Path to `age` private key file |
| `SOPS_AGE_KEY` | — | Inline `age` identity passed through to `sops` |
| `XDG_BIN_HOME` | `~/.local/bin` | Default directory for `install.sh` and `sec shim` |

## Requirements

- Python 3.8+ (stdlib only; building from Git or sdist requires 3.9+)
- `sops` (3.13.3 or newer recommended)
- `age` (`age-keygen`)
- Optional clipboard tool for `sec get -c`: `wl-copy` (and `wl-paste` for `--ttl`), `pbcopy`, `xclip`, or `xsel`
- Optional `direnv` for project `.envrc` integration

## Security Model

- Key names are globally unique; `all` is reserved. Bare `sec clear` also unsets keys exported by this hook via `sec use` and subsequently deleted from the store.
- Writers use an advisory lock and atomically replace the store after validating a staged encrypted copy. Direct SOPS edits and sync tools do not honor the lock. Batch changes and interactive edits use SOPS's temporary plaintext editor file; set `TMPDIR` to a private memory-backed filesystem if needed.
- Scoped children do not inherit the inline `SOPS_AGE_KEY`. Redaction matches literal bytes, standard percent encoding and standard Base64, including short values that may also occur in normal logs. It cannot cover arbitrary transformations or fragments split across different streams.

- Secrets are stored encrypted in `~/.config/secrets/env.sops.yaml` using `sops` and an `age` keypair at `~/.config/sops/age/keys.txt` (`0600`).
- `sec run` and `sec exec` decrypt into memory, strip all unselected managed keys from the child environment, and inject only requested variables.
- `sec run` scans `stdout` and `stderr` across chunk boundaries to mask raw, URL-encoded, and Base64 forms of injected secrets as `[REDACTED:<KEY>]`.
- This prevents accidental leakage into shell profiles, agent context, and logs under the same OS user; full isolation from untrusted code requires a separate OS account or sandbox.

## Comparison

| Capability | `sec` | Raw `sops` | `direnv` | Password manager CLI |
| --- | --- | --- | --- | --- |
| Offline `age` encryption | Yes | Yes | No | Varies |
| Group / single-key scoping | Yes | Whole file only | Per directory | Manual mapping |
| Unrelated secret scrubbing | Yes | No | No | No |
| Output stream redaction | Yes (`stdout`/`stderr`) | No | No | `op run` only |
| Safe key listing (`ls`) | Keys + comments only | All values decrypted | N/A | Requires unlock |
| Zero external dependencies | Python 3 stdlib | Single binary | Single binary | Account / daemon |

## License

[MIT](LICENSE)
