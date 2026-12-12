---
name: sec
description: Use sec to find configured credential names, run a CLI or script with scoped API keys, or manage and troubleshoot SOPS/age-backed secrets, expiry, links, shims and shell integration.
---

# sec

## Use a credential without reading it

1. Find names with `sec ls --no-decrypt` or `sec ls <group> --json`. Use `sec explain <targets> --json` for resolved keys, owners, link paths and expiry status. Never put secret values in comments.
2. Choose the narrowest target. Prefer `group.KEY`; combine required keys with commas. A group includes linked keys, including future additions to linked groups. Avoid `all`.
3. Run the requested command directly, for example `sec run --strict github.GH_TOKEN -- gh repo list`. Put `--strict` before the targets. It stops on expired keys, empty values or an empty selection. Without it, expired keys are skipped and the command can still run.
4. If injection fails, use `sec check`, `sec explain <targets>` and `sec ls --expired`. A successful listing alone does not prove decryption works. Report names and errors, never values.

## Safety boundaries

- Prefer programs that read credentials from the environment. For shell logic, use single quotes so expansion occurs in the child: `sec run --strict github.GH_TOKEN -- sh -c 'test -n "$GH_TOKEN"'`.
- Never read the age private key, request secrets in chat, dump the environment, enable shell tracing, or put credentials in arguments, logs or tracked files. Do not use `sops --decrypt`, `sec get --print`, `sec env --export` or direnv exports to inspect credentials.
- `run` masks selected raw, percent-encoded and standard Base64 values on stdout/stderr only. It is not a sandbox. `exec`, shims, shell wrappers and exports do **not** redact output. Use `exec` only for trusted programs that require direct terminal access.

## Manage only when requested

- New store: `sec init`. Existing store: `sec check`, not `init --force` (overwrites data). If available, `sec deps` shows tool paths; `sec deps install sops` suffices with an existing age identity. Obtain consent before downloads.
- Let the user enter values privately via `sec set <group> <KEY> [-m COMMENT] [-e 12h]`. On an existing key, Enter keeps the value when changing metadata. `-e never` clears expiry. Rotation alone preserves it.
- Preview changes with `sec import --strict <group> <file> --dry-run` or `sec unset --expired --dry-run`. Do not overwrite, delete or bypass confirmation without authorization. Use `sec link <group> <source.KEY>` to share a key rather than duplicate it.
- Check `sec <command> --help` for the installed version's flags.
