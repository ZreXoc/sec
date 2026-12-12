---
name: sec
description: >
  Manage encrypted environment variables and API keys with `sec` (backed by
  `sops` and `age`) instead of plaintext shell exports. Trigger whenever a task
  needs API keys, tokens, or secrets; invokes a CLI or script requiring
  credentials; asks what secrets or env vars are configured; or sets up,
  rotates, exports via `direnv`, or troubleshoots `sec` / `sops` / `age`
  secret management.
---

# `sec` Secret Management

Use `sec` to inspect available secret names, inject only the required credentials into subprocesses, and keep plaintext secrets out of shell profiles, logs, and conversation history.

## Security Rules

- Store secrets only in `~/.config/secrets/env.sops.yaml` (via `sec`), never in `~/.zshenv`, `~/.bashrc`, `.env` files committed to Git, or agent prompts.
- Never read or print `~/.config/sops/age/keys.txt` or plaintext values from `env.sops.yaml`.
- Never run `sops --decrypt`, `sec get --print`, `sec env --export`, or `DIRENV_IN_ENVRC=1 sec env` unless the user explicitly asks to view a secret.

## Agent Workflow

1. **Discover available keys (safe, never prints values)**

   ```bash
   sec ls
   sec ls --json
   sec ls <group>
   sec explain <targets> --json
   sec ls --expired
   sec ls --expires-within 7d
   ```

2. **Run commands with scoped injection + output redaction**

   Pass a comma-separated list of groups, keys, `group.KEY`, or `all` before `--`:

   ```bash
   sec run <group|KEY,...> -- <cmd...>
   sec run --strict <targets> -- <cmd...>  # refuse expired or empty keys and empty selections
   ```

   When referencing injected variables inside shell commands, wrap the inner command in `sh -c '...'` with single quotes so the outer shell does not expand `$VAR` early:

   ```bash
   sec run github -- sh -c 'curl -fsSL -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/user'
   ```

   `sec run` scrubs all other managed keys from the child environment and redacts raw, URL-encoded, and Base64 forms of injected secrets from `stdout` and `stderr` as `[REDACTED:<KEY>]`.

3. **Interactive passthrough (`sec exec`)**

   Use `sec exec <targets> -- <cmd...>` only for wrapper scripts or interactive TUI programs that require direct TTY/PTY ownership and signal passthrough without pipe capture.

4. **Verify configuration health**

   ```bash
   sec check
   ```

## Human Management Reference

- **First-time setup**: `sec init` (creates `age` keypair, `.sops.yaml`, and starter encrypted file)
- **Bulk import**: `sec import <group> <file> [--dry-run] [--keys K1,K2] [--overwrite] [--strict]` (strict mode rejects unsupported lines and missing requested keys)
- **Set or rotate one key**: `sec set <group> <KEY> [-m "comment"] [-e 12h]` (prompts without echo, or reads from `stdin`; omit value with `-m`/`-e` on an existing key to update/clear only its comment or expiration; expired keys stay stored as `(expired)` in `sec ls` and are skipped during env injection)
- **Remove keys**: `sec unset <group> <KEY>` (or `group.KEY`), or batch-prune expired keys with `sec unset --expired [group] [--dry-run] [-y]` (automatically cleans `_sec_expires`, empty groups, and dangling `_sec_links`)
- **Link keys or groups without duplicating secrets**: `sec link <group> <target> [<target>...]`, `sec link [group]`, `sec link -d <group> [<targets...>]` (accepts `group`, bare `KEY`, or `group.KEY`; rejects cycles and propagates value rotation and expiry)
- **Edit interactively**: `sec edit` (opens decrypted YAML in `$EDITOR` and re-encrypts on save)
- **Copy one value to clipboard**: `sec get -c [--ttl N] <KEY>` (clears after `N` seconds if unchanged)
- **Manage CLI wrapper shims**: `sec shim <tool> <targets>`, `sec shim`, `sec shim -d <tool>`
- **Temporary shell export & zero-file wrappers**: add `eval "$(sec hook zsh [-w TOOL:TARGETS])"` (or `bash`) to shell rc, then run `sec use <targets>` / `sec clear [targets]`; or run `sec shell <targets>` for a disposable subshell
- **Directory-scoped `direnv`**: put `eval "$(sec env <group|KEY>)"` inside `.envrc`, then run `direnv allow`
