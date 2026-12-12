"""Shell integration: hook generation, completions, and PATH wrapper shims."""

from __future__ import annotations

import os
import sys

from .common import (
    SHIM_MARKER_RE,
    VALID_FUNC_RE,
    VALID_TOOL_RE,
    VALID_WRAP_TARGET_RE,
    die,
    get_age_key_file,
    get_sec_file,
)
from .deps import find_tool
from .store import build_scoped_env, load_selected, read_metadata, resolve_meta_keys


def parse_wrap_specs(raw_wraps: list[str]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for item in raw_wraps:
        if ":" not in item:
            die(f"invalid --wrap value {item!r} (expected TOOL:TARGETS)", code=2)
        tool, targets = item.split(":", 1)
        tool = tool.strip()
        targets = targets.strip()
        if not VALID_FUNC_RE.match(tool) or tool == "sec":
            die(f"invalid wrapper function name: {tool!r}", code=2)
        tokens = [t.strip() for t in targets.split(",")]
        if not targets or any(not t or not VALID_WRAP_TARGET_RE.match(t) for t in tokens):
            die(f"invalid wrapper targets in {item!r}", code=2)
        parsed.append((tool, ",".join(tokens)))
    return parsed


def render_hook(shell: str, raw_wraps: list[str]) -> int:
    import shlex

    wraps = parse_wrap_specs(raw_wraps)
    print(
        r"""# Keep only names in a function, where an exported key cannot overwrite them.
if ! typeset -f _sec_tracked >/dev/null; then
  _sec_tracked() { "$@"; }
fi

_sec_update_tracked() {
  local _sec_drop=' ' _sec_keep=' ' _sec_name
  while [ "$1" != -- ]; do
    _sec_drop+=" $1 "
    shift
  done
  shift
  for _sec_name do
    case "$_sec_drop$_sec_keep" in
      *" $_sec_name "*) ;;
      *) _sec_keep+="$_sec_name " ;;
    esac
  done
  eval "_sec_tracked() { \"\$@\" $_sec_keep; }"
}

_sec_track() { _sec_tracked _sec_update_tracked -- "$@"; }
_sec_untrack() { _sec_tracked _sec_update_tracked "$@" --; }
_sec_unset_tracked() { if [ "$#" -gt 0 ]; then unset -v "$@"; fi; }

sec() {
  case "${1:-}" in
    use)
      shift
      eval "$(command sec env --export --track "$@" || printf '\nreturn %s\n' "$?")"
      ;;
    clear)
      shift
      if [ "$#" -gt 0 ]; then
        eval "$(command sec env --unset --track "$@" || printf '\nreturn %s\n' "$?")"
      else
        eval "$(command sec env --unset || printf '\n(exit %s)\n' "$?")" || set -- "$?"
        _sec_tracked _sec_unset_tracked || return "${1:-$?}"
        _sec_tracked() { "$@"; }
        return "${1:-0}"
      fi
      ;;
    *)
      command sec "$@"
      ;;
  esac
}"""
    )
    lookup_cmd = "whence -p" if shell == "zsh" else "type -P"
    for tool, targets in wraps:
        q_tool = shlex.quote(tool)
        q_targets = shlex.quote(targets)
        print(
            f"""
{tool}() {{
  local _sec_bin _sec_file _sec_key
  _sec_bin="$({lookup_cmd} {q_tool})" || {{ printf '%s: command not found\\n' {q_tool} >&2; return 127; }}
  _sec_file="${{SEC_FILE:-$HOME/.config/secrets/env.sops.yaml}}"
  _sec_key="${{SOPS_AGE_KEY_FILE:-$HOME/.config/sops/age/keys.txt}}"
  if [ -r "$_sec_file" ] && {{ [ -n "${{SOPS_AGE_KEY:-}}" ] || [ -r "$_sec_key" ]; }}; then
    command sec exec {q_targets} -- "$_sec_bin" "$@"
  else
    command env -u SOPS_AGE_KEY "$_sec_bin" "$@"
  fi
}}"""
        )
    print(
        r"""
_sec_targets() {
  local _f="${SEC_FILE:-$HOME/.config/secrets/env.sops.yaml}"
  [ -r "$_f" ] || return 0
  awk '/^sops:/{exit} /^_sec_expires:/{sec=1; next} /^_sec_links:/{sec=2; next} /^[A-Za-z0-9_-]+:/{sec=0; sub(/:.*/,""); if(!seen[$0]++) print; next} sec==2 && /^  +["'\'']?[A-Za-z0-9_-]+["'\'']?:/{gsub(/^ +|["'\'']|:.*/,""); if(!seen[$0]++) print; next} sec==0 && /^  +["'\'']?[A-Za-z_][A-Za-z0-9_]*["'\'']?:/{gsub(/^ +|["'\'']|:.*/,""); if(!seen[$0]++) print}' "$_f" 2>/dev/null
}"""
    )
    if shell == "zsh":
        print(
            r"""
_sec() {
  local -a subcmds targets
  subcmds=(
    'deps:Show or install private dependencies'
    'init:Initialize age keypair and encrypted secrets file'
    'ls:List groups, keys, and comments'
    'explain:Show selected keys, sources, and status without values'
    'set:Set or rotate a key'
    'unset:Remove a key or prune expired keys'
    'link:Link keys or groups into a composite group'
    'edit:Edit encrypted file in $EDITOR'
    'get:Copy secret to clipboard'
    'run:Run command with scoped secrets and redaction'
    'exec:Exec command with scoped secrets'
    'env:Print export or unset lines for eval'
    'hook:Print shell wrapper and completions'
    'use:Export targets into current shell'
    'clear:Unset exported targets from current shell'
    'shell:Spawn scoped subshell'
    'shim:Manage wrapper shims'
    'import:Import keys from a dotenv or shell file'
    'check:Verify permissions and consistency'
  )
  if (( CURRENT == 2 )); then
    _describe -t commands 'sec subcommand' subcmds
    return
  fi
  case "${words[2]}" in
    shim)
      if (( CURRENT >= 4 )) && [[ "${words[3]}" != -* ]]; then
        targets=(${(f)"$(_sec_targets)"})
        compadd -a targets
      fi
      ;;
    run|exec|env|use|clear|shell|get|ls|list|link|explain)
      targets=(${(f)"$(_sec_targets)"})
      compadd -a targets
      ;;
  esac
}
if (( $+functions[compdef] )); then
  compdef _sec sec
fi"""
        )
    else:
        print(
            r"""
_sec_complete() {
  local cur subcmd targets
  cur="${COMP_WORDS[COMP_CWORD]}"
  subcmd="${COMP_WORDS[1]:-}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "deps init ls explain set unset link edit get run exec env hook use clear shell shim import check" -- "$cur") )
    return 0
  fi
  case "$subcmd" in
    shim)
      if [ "$COMP_CWORD" -ge 3 ] && [[ "${COMP_WORDS[2]:-}" != -* ]]; then
        targets="$(_sec_targets)"
        COMPREPLY=( $(compgen -W "$targets" -- "$cur") )
      fi
      ;;
    run|exec|env|use|clear|shell|get|ls|list|link|explain)
      targets="$(_sec_targets)"
      COMPREPLY=( $(compgen -W "$targets" -- "$cur") )
      ;;
  esac
}
if type complete >/dev/null 2>&1; then
  complete -F _sec_complete sec
fi"""
        )
    return 0


def cmd_hook(args) -> int:
    return render_hook(args.shell, args.wrap)


def try_fast_hook(rest: list[str]) -> int | None:
    if any(tok in ("-h", "--help") for tok in rest):
        return None
    wraps: list[str] = []
    positionals: list[str] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            positionals.extend(rest[i + 1 :])
            break
        if tok in ("-w", "--wrap"):
            if i + 1 >= len(rest):
                return None
            wraps.append(rest[i + 1])
            i += 2
            continue
        if tok.startswith("--wrap="):
            wraps.append(tok[7:])
            i += 1
            continue
        if tok.startswith("-w") and len(tok) > 2:
            wraps.append(tok[2:])
            i += 1
            continue
        if tok.startswith("-"):
            return None
        positionals.append(tok)
        i += 1

    if len(positionals) != 1 or positionals[0] not in ("zsh", "bash"):
        return None
    return render_hook(positionals[0], wraps)


def cmd_use(_args) -> int:
    print(
        "sec use: shell hook is not active; add 'eval \"$(sec hook zsh)\"' (or bash) to your shell rc, "
        "or run: eval \"$(sec env --export <targets>)\"",
        file=sys.stderr,
    )
    return 2


def cmd_clear(_args) -> int:
    print(
        "sec clear: shell hook is not active; add 'eval \"$(sec hook zsh)\"' (or bash) to your shell rc, "
        "or run: eval \"$(sec env --unset all)\"",
        file=sys.stderr,
    )
    return 2


def read_shim_target(path) -> str | None:
    if path.is_symlink() or not path.is_file():
        return None
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            head = handle.read(512)
    except OSError:
        return None
    m = SHIM_MARKER_RE.search(head)
    return m.group(1) if m else None


def render_shim_script(target_spec: str) -> str:
    import shlex

    return (
        "#!/bin/sh\n"
        f"# sec-shim: {target_spec}\n"
        f'exec sec _shim "$0" {shlex.quote(target_spec)} "$@"\n'
    )


def cmd_shim_exec(raw_args: list[str]) -> int:
    from pathlib import Path
    import shutil

    if len(raw_args) < 2:
        die("usage: sec _shim <self-path> <targets> [args...]", code=2)

    self_path, target_spec, *tool_args = raw_args
    tool_name = os.path.basename(self_path)
    if os.path.sep not in self_path and (os.altsep is None or os.altsep not in self_path):
        resolved_self = shutil.which(self_path) or self_path
    else:
        resolved_self = self_path
    self_real = os.path.realpath(resolved_self)

    real_bin: str | None = None
    for raw_dir in os.environ.get("PATH", "").split(os.pathsep):
        d = raw_dir or "."
        cand = os.path.join(d, tool_name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            cand_real = os.path.realpath(cand)
            if cand_real != self_real and read_shim_target(Path(cand_real)) is None:
                real_bin = cand
                break

    if not real_bin:
        die(f"{tool_name}: underlying binary not found in PATH", code=127)

    sec_file = get_sec_file()
    has_age = "SOPS_AGE_KEY" in os.environ or get_age_key_file().exists()
    if sec_file.is_file() and os.access(sec_file, os.R_OK) and has_age and find_tool("sops"):
        flat, selected = load_selected(target_spec)
        child_env = build_scoped_env(flat, selected)
    else:
        child_env = os.environ.copy()
        child_env.pop("SOPS_AGE_KEY", None)

    try:
        os.execve(real_bin, [real_bin, *tool_args], child_env)
    except FileNotFoundError:
        die(f"command not found: {real_bin}", code=127)
    except PermissionError:
        die(f"permission denied: {real_bin}", code=126)
    return 0


def shim_add(tool: str, targets: list[str], raw_bin_dir: str, force: bool) -> int:
    import pathlib
    import tempfile

    if not VALID_TOOL_RE.match(tool) or tool == "sec":
        die(f"invalid shim tool name: {tool!r}")

    spec = ",".join(targets)
    sec_file = get_sec_file()
    meta, raw_link_groups = read_metadata(sec_file)
    resolve_meta_keys(spec, meta, link_groups=raw_link_groups)

    bin_dir = pathlib.Path(raw_bin_dir).expanduser()
    bin_dir.mkdir(parents=True, exist_ok=True)
    target_path = bin_dir / tool

    if target_path.is_dir():
        die(f"refusing to overwrite directory at {target_path}")
    if target_path.exists() or target_path.is_symlink():
        existing_target = read_shim_target(target_path)
        if existing_target is None and not force:
            die(f"refusing to overwrite existing file {target_path} (pass --force to replace)")
        if target_path.is_symlink():
            target_path.unlink()

    tmp_shim = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{tool}.", dir=bin_dir)
        tmp_shim = pathlib.Path(tmp_name)
        os.fchmod(fd, 0o755)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(render_shim_script(spec))
        os.replace(tmp_shim, target_path)
        tmp_shim = None
    finally:
        if tmp_shim is not None and tmp_shim.exists():
            tmp_shim.unlink()
    os.chmod(target_path, 0o755)
    print(f"Installed shim: {target_path} -> {spec}")
    return 0


def shim_ls(raw_bin_dir: str) -> int:
    import pathlib

    bin_dir = pathlib.Path(raw_bin_dir).expanduser()
    if not bin_dir.is_dir():
        print(f"No shims found in {bin_dir}.")
        return 0

    found: list[tuple[str, str]] = []
    for entry in sorted(bin_dir.iterdir(), key=lambda p: p.name):
        target = read_shim_target(entry)
        if target is not None:
            found.append((entry.name, target))

    if not found:
        print(f"No shims found in {bin_dir}.")
        return 0

    width = max(len(name) for name, _ in found)
    for name, target in found:
        print(f"{name:<{width}}  ->  {target}")
    return 0


def shim_rm(tool: str, raw_bin_dir: str) -> int:
    import pathlib

    if not VALID_TOOL_RE.match(tool):
        die(f"invalid shim tool name: {tool!r}")

    target_path = pathlib.Path(raw_bin_dir).expanduser() / tool
    if not target_path.exists() and not target_path.is_symlink():
        die(f"shim not found: {target_path}")
    if read_shim_target(target_path) is None:
        die(f"refusing to remove unmanaged file: {target_path}")

    target_path.unlink()
    print(f"Removed shim: {target_path}")
    return 0


def cmd_shim(args) -> int:
    if args.remove:
        if args.tool or args.targets:
            die("cannot combine -d/--rm with positional arguments", code=2)
        return shim_rm(args.remove, args.bin_dir)
    if args.tool is None:
        return shim_ls(args.bin_dir)
    if not args.targets:
        die("missing targets (expected: sec shim <tool> <targets...>)", code=2)
    return shim_add(args.tool, args.targets, args.bin_dir, args.force)
