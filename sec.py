#!/bin/sh
""":"
if [ "${1:-}" = "hook" ]; then
  _sec_cache=1
  for _sec_a in "$@"; do
    case "$_sec_a" in
      -h|--help) _sec_cache=0; break ;;
    esac
  done
  if [ "$_sec_cache" -eq 1 ]; then
    if [ "$#" -eq 2 ] && { [ "$2" = "zsh" ] || [ "$2" = "bash" ]; }; then
      _sec_k="$2"
    else
      _sec_ck="$(printf '%s\037' "$@" | cksum)"
      _sec_k="${_sec_ck%% *}-${_sec_ck##* }"
    fi
    _sec_dir="${XDG_CACHE_HOME:-$HOME/.cache}/sec"
    _sec_cf="$_sec_dir/hook-${_sec_k}.sh"
    if [ -s "$_sec_cf" ] && [ ! "$0" -nt "$_sec_cf" ]; then
      exec cat "$_sec_cf"
    fi
    if mkdir -p "$_sec_dir" 2>/dev/null && [ -w "$_sec_dir" ]; then
      _sec_tmp="$_sec_dir/.hook-${_sec_k}.$$"
      if python3 "$0" "$@" > "$_sec_tmp"; then
        mv -f "$_sec_tmp" "$_sec_cf" 2>/dev/null && exec cat "$_sec_cf"
        cat "$_sec_tmp"
        rm -f "$_sec_tmp"
        exit 0
      else
        _sec_rc=$?
        rm -f "$_sec_tmp"
        exit "$_sec_rc"
      fi
    fi
  fi
fi
exec python3 "$0" "$@"
"""
from __future__ import annotations

# Minimal secrets manager wrapper around sops + age (stdlib only).

import os
import re
import sys


DEFAULT_SEC_FILE_STR = "~/.config/secrets/env.sops.yaml"
DEFAULT_AGE_KEY_FILE_STR = "~/.config/sops/age/keys.txt"
EXPIRES_SECTION = "_sec_expires"
RESERVED_GROUPS = frozenset({"sops", EXPIRES_SECTION})

GROUP_RE = re.compile(r"^([A-Za-z0-9_-]+):\s*(?:\{\}\s*)?(?:#.*)?$")
KEY_RE = re.compile(
    r'^\s{2,}(?:"([A-Za-z_][A-Za-z0-9_]*)"|\'([A-Za-z_][A-Za-z0-9_]*)\'|([A-Za-z_][A-Za-z0-9_]*)):\s'
)
EXPIRES_LINE_RE = re.compile(
    r'^\s{2,}(?:"([A-Za-z_][A-Za-z0-9_]*)"|\'([A-Za-z_][A-Za-z0-9_]*)\'|([A-Za-z_][A-Za-z0-9_]*)):\s*(.+?)\s*$'
)
DURATION_TOKEN_RE = re.compile(
    r"(\d+)\s*(weeks?|wks?|w|days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)",
    re.IGNORECASE,
)
VALID_GROUP_RE = re.compile(r"^[A-Za-z0-9_-]+$")
VALID_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
VALID_TOOL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
VALID_FUNC_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
VALID_WRAP_TARGET_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
AGE_PUB_RE = re.compile(r"^#\s*public key:\s*(age1[0-9a-z]+)\s*$", re.MULTILINE)
IMPORT_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
SHIM_MARKER_RE = re.compile(
    r"^#\s*(?:sec-shim:\s*|Managed by sec shim \(target=)([^)\r\n]+)", re.MULTILINE
)


def get_sec_file() -> pathlib.Path:
    import pathlib

    raw = os.environ.get("SEC_FILE")
    return pathlib.Path(raw or DEFAULT_SEC_FILE_STR).expanduser()


def get_age_key_file() -> pathlib.Path:
    import pathlib

    raw = os.environ.get("SOPS_AGE_KEY_FILE")
    return pathlib.Path(raw or DEFAULT_AGE_KEY_FILE_STR).expanduser()


def sops_env() -> dict[str, str]:
    env = os.environ.copy()
    if "SOPS_AGE_KEY_FILE" not in env:
        age_key_file = os.path.expanduser(DEFAULT_AGE_KEY_FILE_STR)
        if os.path.exists(age_key_file):
            env["SOPS_AGE_KEY_FILE"] = age_key_file
    return env


def die(msg: str, code: int = 1) -> None:
    print(f"sec: {msg}", file=sys.stderr)
    raise SystemExit(code)


def extract_age_public_key(age_key_file: pathlib.Path) -> str:
    import shutil
    import subprocess

    if shutil.which("age-keygen"):
        proc = subprocess.run(
            ["age-keygen", "-y", str(age_key_file)],
            capture_output=True,
            text=True,
        )
        pub = proc.stdout.strip()
        if proc.returncode == 0 and pub.startswith("age1"):
            return pub

    m = AGE_PUB_RE.search(age_key_file.read_text(encoding="utf-8"))
    if m:
        return m.group(1)

    die(f"could not derive age public key from {age_key_file} (install 'age')")
    return ""


def generate_age_keypair(age_key_file: pathlib.Path) -> None:
    import pathlib
    import shutil
    import subprocess
    import tempfile

    age_key_file.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(age_key_file.parent, 0o700)

    if not shutil.which("age-keygen"):
        die("'age-keygen' not found in PATH; install 'age' first")
        return

    with tempfile.TemporaryDirectory(dir=age_key_file.parent) as tmpdir:
        os.chmod(tmpdir, 0o700)
        tmp_key = pathlib.Path(tmpdir) / "keys.txt"
        proc = subprocess.run(
            ["age-keygen", "-o", str(tmp_key)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            err = proc.stderr.strip() or f"age-keygen exited with {proc.returncode}"
            die(f"failed to generate age keypair: {err}")
        os.chmod(tmp_key, 0o600)
        os.replace(tmp_key, age_key_file)
    os.chmod(age_key_file, 0o600)


def parse_iso_utc(raw: str):
    from datetime import datetime, timezone

    s = raw.strip()
    if not s:
        return None
    if s[-1] in ("Z", "z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.now().astimezone().tzinfo)
    return dt.astimezone(timezone.utc)


def parse_expires_spec(raw: str) -> str | None:
    from datetime import datetime, timedelta, timezone

    s = raw.strip()
    if not s or s.lower() in ("none", "never"):
        return None

    pos = 0
    total_secs = 0
    matched_any = False
    for m in DURATION_TOKEN_RE.finditer(s):
        if s[pos : m.start()].strip():
            matched_any = False
            break
        matched_any = True
        num = int(m.group(1))
        unit = m.group(2).lower()
        if unit.startswith("w"):
            total_secs += num * 604800
        elif unit.startswith("d"):
            total_secs += num * 86400
        elif unit.startswith("h"):
            total_secs += num * 3600
        elif unit.startswith("m"):
            total_secs += num * 60
        else:
            total_secs += num
        pos = m.end()

    if matched_any and not s[pos:].strip():
        if total_secs <= 0:
            die(f"expiration duration must be greater than zero: {raw!r}", code=2)
        dt_utc = datetime.now(timezone.utc) + timedelta(seconds=total_secs)
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        try:
            dt_day = datetime.strptime(s, "%Y-%m-%d").replace(hour=23, minute=59, second=59)
        except ValueError:
            die(f"invalid expiration date: {raw!r}", code=2)
        local_tz = datetime.now().astimezone().tzinfo
        return dt_day.replace(tzinfo=local_tz).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    dt_parsed = parse_iso_utc(s)
    if dt_parsed is None:
        die(
            f"invalid expiration specification: {raw!r} "
            "(expected duration like 12h/11h59min/7d, date YYYY-MM-DD, ISO timestamp, or 'never')",
            code=2,
        )
    return dt_parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def format_expiry_tag(exp_iso: str, now_utc) -> tuple[str, bool]:
    dt = parse_iso_utc(exp_iso)
    if dt is None:
        return "(invalid-expiry)", True
    rem = int((dt - now_utc).total_seconds())
    if rem <= 0:
        return "(expired)", True
    if rem < 60:
        return f"({rem}s)", False
    if rem < 3600:
        return f"({rem // 60}min)", False
    if rem < 86400:
        hours, mins = rem // 3600, (rem % 3600) // 60
        return (f"({hours}h{mins}min)" if mins > 0 else f"({hours}h)"), False
    days, hours = rem // 86400, (rem % 86400) // 3600
    return (f"({days}d{hours}h)" if hours > 0 else f"({days}d)"), False


def is_expired_iso(exp_iso: str, now_utc) -> bool:
    dt = parse_iso_utc(exp_iso)
    return dt is None or dt <= now_utc


def filter_expired_selected(
    selected: dict[str, str],
    expires: dict[str, str],
) -> tuple[dict[str, str], list[str]]:
    if not expires or not selected or not any(k in expires for k in selected):
        return selected, []

    from datetime import datetime, timezone

    now_utc = datetime.now(timezone.utc)
    active: dict[str, str] = {}
    skipped: list[str] = []
    for k, v in selected.items():
        if k in expires and is_expired_iso(expires[k], now_utc):
            skipped.append(k)
        else:
            active[k] = v
    if skipped:
        print(
            f"sec: warning: skipping expired key(s): {', '.join(skipped)}",
            file=sys.stderr,
        )
    return active, skipped


def parse_yaml_meta_and_expires_text(
    text: str,
) -> tuple[dict[str, list[tuple[str, str]]], dict[str, str]]:
    """Extract group metadata (excluding reserved sections) and plaintext expiry timestamps."""
    meta: dict[str, list[tuple[str, str]]] = {}
    expires: dict[str, str] = {}
    current_group: str | None = None
    pending_comments: list[str] = []

    for raw_line in text.splitlines():
        if raw_line.rstrip() == "sops:":
            break
        stripped = raw_line.strip()
        if not stripped:
            pending_comments.clear()
            continue
        if stripped.startswith("#"):
            comment_text = stripped.lstrip("#").strip()
            if (
                current_group is not None
                and current_group != EXPIRES_SECTION
                and comment_text
                and not comment_text.startswith("ENC[")
            ):
                pending_comments.append(comment_text)
            continue

        # Top-level group header
        if not raw_line[0].isspace():
            m_grp = GROUP_RE.match(raw_line)
            if m_grp:
                current_group = m_grp.group(1)
                if current_group == "sops":
                    break
                if current_group != EXPIRES_SECTION:
                    meta.setdefault(current_group, [])
            else:
                current_group = None
            pending_comments.clear()
            continue

        # Indented key inside reserved expiration section or user group
        if current_group == EXPIRES_SECTION:
            m_exp = EXPIRES_LINE_RE.match(raw_line)
            if m_exp:
                exp_key = m_exp.group(1) or m_exp.group(2) or m_exp.group(3)
                exp_val = m_exp.group(4).strip()
                if len(exp_val) >= 2 and (
                    (exp_val[0] == '"' and exp_val[-1] == '"')
                    or (exp_val[0] == "'" and exp_val[-1] == "'")
                ):
                    exp_val = exp_val[1:-1]
                if exp_val and not exp_val.startswith("ENC["):
                    expires[exp_key] = exp_val
            continue

        if current_group is not None:
            m_key = KEY_RE.match(raw_line)
            if m_key:
                key = m_key.group(1) or m_key.group(2) or m_key.group(3)
                desc = "; ".join(pending_comments)
                meta[current_group].append((key, desc))
                pending_comments.clear()

    return meta, expires


def parse_yaml_meta_text(text: str) -> dict[str, list[tuple[str, str]]]:
    """Extract group names, key names, and non-ENC comments from YAML text (ignores values)."""
    return parse_yaml_meta_and_expires_text(text)[0]


def parse_yaml_meta(path: pathlib.Path) -> dict[str, list[tuple[str, str]]]:
    """Read group/key names and plaintext comments from YAML without decrypting."""
    if not path.exists():
        die(f"secrets file not found: {path}")
    return parse_yaml_meta_text(path.read_text(encoding="utf-8"))


def parse_raw_expiry_keys(sec_file: pathlib.Path) -> set[str]:
    """Return key names currently listed under `_sec_expires` without decrypting values."""
    keys: set[str] = set()
    in_expires = False
    for raw_line in sec_file.read_text(encoding="utf-8").splitlines():
        if raw_line.rstrip() == "sops:":
            break
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line[0].isspace():
            m_grp = GROUP_RE.match(raw_line)
            in_expires = bool(m_grp and m_grp.group(1) == EXPIRES_SECTION)
            continue
        if in_expires:
            m_key = KEY_RE.match(raw_line)
            if m_key:
                key = m_key.group(1) or m_key.group(2) or m_key.group(3)
                keys.add(key)
    return keys


def decrypt_all(
    sec_file: os.PathLike[str] | str,
) -> tuple[dict[str, dict[str, str]], dict[str, tuple[str, str]], dict[str, str]]:
    import json
    import shutil
    import subprocess

    if not shutil.which("sops"):
        die("sops binary not found in PATH")
    if not os.path.exists(sec_file):
        die(f"secrets file not found: {sec_file}")

    proc = subprocess.run(
        ["sops", "--decrypt", "--output-type", "json", str(sec_file)],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops exited with {proc.returncode}"
        die(f"failed to decrypt {sec_file}: {err}")

    try:
        raw_data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        die(f"invalid decrypted JSON from sops: {exc}")

    if not isinstance(raw_data, dict):
        die("unexpected top-level structure in secrets file (expected mapping)")

    groups: dict[str, dict[str, str]] = {}
    flat: dict[str, tuple[str, str]] = {}
    expires: dict[str, str] = {}

    if EXPIRES_SECTION in raw_data:
        raw_exp = raw_data[EXPIRES_SECTION]
        if not isinstance(raw_exp, dict):
            die(f"reserved section '{EXPIRES_SECTION}' must map key names to timestamps")
        for ek, ev in raw_exp.items():
            expires[str(ek)] = "" if ev is None else str(ev)

    for group, mapping in raw_data.items():
        if group in RESERVED_GROUPS:
            continue
        if not isinstance(mapping, dict):
            die(f"group '{group}' must map to key/value pairs")
        gmap: dict[str, str] = {}
        for key, val in mapping.items():
            if not isinstance(val, str):
                val = str(val) if val is not None else ""
            if key in flat:
                prev_group, _ = flat[key]
                die(f"duplicate key '{key}' found in groups '{prev_group}' and '{group}'")
            gmap[key] = val
            flat[key] = (group, val)
        groups[group] = gmap

    return groups, flat, expires


def resolve_targets(
    spec: str,
    groups: dict[str, dict[str, str]],
    flat: dict[str, tuple[str, str]],
) -> dict[str, str]:
    tokens = [tok.strip() for tok in spec.split(",")]
    if not spec.strip() or any(not tok for tok in tokens):
        die(f"invalid target specification: {spec!r}")

    selected: dict[str, str] = {}
    for tok in tokens:
        if tok == "all":
            for gmap in groups.values():
                selected.update(gmap)
        elif "." in tok:
            group, key = tok.split(".", 1)
            if group not in groups or key not in groups[group]:
                die(f"unknown secret target: {tok}")
            selected[key] = groups[group][key]
        elif tok in groups:
            selected.update(groups[tok])
        elif tok in flat:
            _, val = flat[tok]
            selected[tok] = val
        else:
            die(f"unknown group or key: {tok}")

    return selected


def split_run_command(remainder: list[str]) -> list[str]:
    if remainder and remainder[0] == "--":
        remainder = remainder[1:]
    if not remainder:
        die("missing command after target (expected: sec run <targets> -- <cmd...>)")
    return remainder


def cmd_init(args: argparse.Namespace) -> int:
    import pathlib
    import shutil
    import subprocess
    import tempfile

    if not shutil.which("sops"):
        die("sops binary not found in PATH")

    sec_file = get_sec_file()
    age_key_file = get_age_key_file()
    sops_cfg = sec_file.parent / ".sops.yaml"

    sec_file.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(sec_file.parent, 0o700)

    if not age_key_file.exists():
        generate_age_keypair(age_key_file)
        age_state = "created"
    else:
        os.chmod(age_key_file, 0o600)
        age_state = "existing"

    pub = extract_age_public_key(age_key_file)

    if not sops_cfg.exists() or args.force:
        cfg_content = (
            "creation_rules:\n"
            "  - path_regex: \\.sops\\.(yaml|yml|env|json)$\n"
            f"    age: {pub}\n"
        )
        sops_cfg.write_text(cfg_content, encoding="utf-8")
        os.chmod(sops_cfg, 0o644)
        cfg_state = "created" if not args.force else "written"
    else:
        cfg_state = "existing"

    if not sec_file.exists() or args.force:
        starter_yaml = (
            "# Managed by sops + age via `sec`.\n"
            "# Keys and comments are listed by `sec ls`; values remain encrypted on disk.\n\n"
            "default:\n"
            "  # Replace or remove this placeholder with `sec set` / `sec unset`\n"
            '  EXAMPLE_KEY: "replace-me"\n'
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chmod(tmpdir, 0o700)
            tmp_in = pathlib.Path(tmpdir) / "env.sops.yaml"
            tmp_in.write_text(starter_yaml, encoding="utf-8")
            os.chmod(tmp_in, 0o600)
            proc = subprocess.run(
                [
                    "sops",
                    "--config",
                    str(sops_cfg),
                    "--encrypt",
                    "--age",
                    pub,
                    "--input-type",
                    "yaml",
                    "--output-type",
                    "yaml",
                    str(tmp_in),
                ],
                env=sops_env(),
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                err = proc.stderr.strip() or f"sops exited with {proc.returncode}"
                die(f"failed to initialize {sec_file}: {err}")

        tmp_dest: pathlib.Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".sec-init.", dir=sec_file.parent)
            tmp_dest = pathlib.Path(tmp_name)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(proc.stdout)
            os.replace(tmp_dest, sec_file)
            tmp_dest = None
            os.chmod(sec_file, 0o600)
        finally:
            if tmp_dest is not None and tmp_dest.exists():
                tmp_dest.unlink()
        sec_state = "created" if not args.force else "written"
    else:
        sec_state = "existing"

    print("Initialized sec:")
    print(f"  age key ({age_state}):     {age_key_file} (public: {pub})")
    print(f"  sops config ({cfg_state}): {sops_cfg}")
    print(f"  secrets ({sec_state}):     {sec_file}")
    print(f"Back up {age_key_file} to a password manager; never commit it to Git.")
    return 0


def cmd_ls(args: argparse.Namespace) -> int:
    import json
    import shutil
    import subprocess

    sec_file = get_sec_file()
    if not sec_file.exists():
        die(f"secrets file not found: {sec_file}")

    meta: dict[str, list[tuple[str, str]]] | None = None
    expires: dict[str, str] = {}
    if (
        not args.no_decrypt
        and shutil.which("sops")
        and ("SOPS_AGE_KEY" in os.environ or get_age_key_file().exists())
    ):
        proc = subprocess.run(
            ["sops", "--decrypt", "--output-type", "yaml", str(sec_file)],
            env=sops_env(),
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            meta, expires = parse_yaml_meta_and_expires_text(proc.stdout)

    if meta is None:
        meta = parse_yaml_meta(sec_file)

    if args.group:
        if args.group not in meta:
            die(f"unknown group: {args.group}")
        meta = {args.group: meta[args.group]}

    now_utc = None
    if expires:
        from datetime import datetime, timezone

        now_utc = datetime.now(timezone.utc)

    if args.json:
        groups_payload: dict[str, list[dict[str, object]]] = {}
        for grp, items in meta.items():
            grp_entries: list[dict[str, object]] = []
            for k, desc in items:
                entry: dict[str, object] = {"key": k, "description": desc}
                if k in expires and now_utc is not None:
                    entry["expires_at"] = expires[k]
                    entry["expired"] = is_expired_iso(expires[k], now_utc)
                grp_entries.append(entry)
            groups_payload[grp] = grp_entries
        payload = {"file": str(sec_file), "groups": groups_payload}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    for idx, (grp, items) in enumerate(meta.items()):
        if idx > 0:
            print()
        print(f"[{grp}]")
        if not items:
            print("  (empty)")
            continue
        width = max(len(k) for k, _ in items)
        tags: dict[str, str] = {}
        if now_utc is not None:
            for k, _ in items:
                if k in expires:
                    tags[k] = format_expiry_tag(expires[k], now_utc)[0]
        tag_width = max((len(t) for t in tags.values()), default=0)
        for k, desc in items:
            tag = tags.get(k, "")
            if tag_width > 0:
                if desc:
                    print(f"  {k:<{width}}  {tag:<{tag_width}}  # {desc}")
                elif tag:
                    print(f"  {k:<{width}}  {tag}")
                else:
                    print(f"  {k}")
            elif desc:
                print(f"  {k:<{width}}  # {desc}")
            else:
                print(f"  {k}")
    return 0


def cmd_edit(_args: argparse.Namespace) -> int:
    import shutil

    sec_file = get_sec_file()
    if not shutil.which("sops"):
        die("sops binary not found in PATH")
    if not sec_file.exists():
        die(f"secrets file not found: {sec_file}")
    os.execvpe("sops", ["sops", str(sec_file)], sops_env())
    return 0


def update_yaml_key_comment(text: str, group: str, key: str, comment: str) -> str:
    """Attach, replace, or clear indented `#` comment lines directly above `group`.`key`."""
    lines = text.splitlines()
    current_group: str | None = None
    key_idx: int | None = None

    for idx, raw_line in enumerate(lines):
        if raw_line.rstrip() == "sops:":
            break
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line[0].isspace():
            m_grp = GROUP_RE.match(raw_line)
            if m_grp:
                current_group = m_grp.group(1)
                if current_group == "sops":
                    break
            else:
                current_group = None
            continue
        if current_group == group:
            m_key = KEY_RE.match(raw_line)
            if m_key:
                found_key = m_key.group(1) or m_key.group(2) or m_key.group(3)
                if found_key == key:
                    key_idx = idx
                    break

    if key_idx is None:
        die(f"key not found in YAML: {group}.{key}")

    indent = lines[key_idx][: len(lines[key_idx]) - len(lines[key_idx].lstrip(" \t"))]
    comment_start = key_idx
    while (
        comment_start > 0
        and lines[comment_start - 1].startswith((" ", "\t"))
        and lines[comment_start - 1].lstrip().startswith("#")
    ):
        comment_start -= 1

    new_comments = [f"{indent}# {ln.strip()}" for ln in comment.splitlines() if ln.strip()]
    lines[comment_start:key_idx] = new_comments
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def cmd_edit_comment(raw_args: list[str]) -> int:
    if len(raw_args) != 1:
        die("usage: sec _edit-comment <yaml-path>", code=2)

    group = os.environ.get("_SEC_COMMENT_GROUP", "")
    key = os.environ.get("_SEC_COMMENT_KEY", "")
    comment = os.environ.get("_SEC_COMMENT_TEXT")
    if not group or not key or comment is None:
        die("missing comment editor context", code=2)

    path = raw_args[0]
    with open(path, "r", encoding="utf-8") as handle:
        original = handle.read()
    updated = update_yaml_key_comment(original, group, key, comment)
    if updated != original:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(updated)
    return 0


def set_yaml_key_comment(
    sec_file: os.PathLike[str] | str,
    group: str,
    key: str,
    comment: str,
) -> None:
    import shlex
    import subprocess

    editor_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(os.path.abspath(__file__))} _edit-comment"
    env = sops_env()
    env["SOPS_EDITOR"] = editor_cmd
    env["EDITOR"] = editor_cmd
    env.pop("VISUAL", None)
    env["_SEC_COMMENT_GROUP"] = group
    env["_SEC_COMMENT_KEY"] = key
    env["_SEC_COMMENT_TEXT"] = comment

    proc = subprocess.run(
        ["sops", str(sec_file)],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if proc.returncode not in (0, 200):
        err = proc.stderr.strip() or f"sops exited with {proc.returncode}"
        die(f"failed to update comment for {group}.{key}: {err}")


def set_key_expiry(sec_file: pathlib.Path, key: str, iso_utc: str) -> None:
    import json
    import subprocess

    expiry_keys = parse_raw_expiry_keys(sec_file)
    if expiry_keys:
        index_expr = f"[{json.dumps(EXPIRES_SECTION)}][{json.dumps(key)}]"
        stdin_payload = json.dumps(iso_utc)
    else:
        index_expr = f"[{json.dumps(EXPIRES_SECTION)}]"
        stdin_payload = json.dumps({key: iso_utc})

    proc = subprocess.run(
        ["sops", "set", "--value-stdin", str(sec_file), index_expr],
        input=stdin_payload,
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops set exited with {proc.returncode}"
        die(f"failed to set expiration for {key}: {err}")


def clear_key_expiry(sec_file: pathlib.Path, key: str) -> bool:
    import json
    import subprocess

    expiry_keys = parse_raw_expiry_keys(sec_file)
    if key not in expiry_keys:
        return False

    if len(expiry_keys) == 1:
        index_expr = f"[{json.dumps(EXPIRES_SECTION)}]"
    else:
        index_expr = f"[{json.dumps(EXPIRES_SECTION)}][{json.dumps(key)}]"

    proc = subprocess.run(
        ["sops", "unset", str(sec_file), index_expr],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops unset exited with {proc.returncode}"
        die(f"failed to clear expiration for {key}: {err}")
    return True


def warn_if_rotated_key_expired(sec_file: pathlib.Path, group: str, key: str) -> None:
    import json
    import subprocess

    if key not in parse_raw_expiry_keys(sec_file):
        return
    extract_expr = f"[{json.dumps(EXPIRES_SECTION)}][{json.dumps(key)}]"
    proc = subprocess.run(
        ["sops", "--decrypt", "--extract", extract_expr, str(sec_file)],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return
    from datetime import datetime, timezone

    if is_expired_iso(proc.stdout.strip(), datetime.now(timezone.utc)):
        print(
            f"sec: warning: {group}.{key} is expired (pass -e <duration> to renew or -e never to clear)",
            file=sys.stderr,
        )


def cmd_set(args: argparse.Namespace) -> int:
    import getpass
    import json
    import shutil
    import subprocess

    sec_file = get_sec_file()
    group = args.group
    key = args.key
    message = args.message
    expires_arg = args.expires

    if not VALID_GROUP_RE.match(group):
        die(f"invalid group name: {group!r}")
    if group in RESERVED_GROUPS:
        die(f"reserved group name: {group!r}")
    if not VALID_KEY_RE.match(key):
        die(f"invalid key name: {key!r}")
    if message is not None and "\x00" in message:
        die("comment must not contain NUL bytes", code=2)

    parsed_expiry: str | None = None
    if expires_arg is not None:
        parsed_expiry = parse_expires_spec(expires_arg)

    if not shutil.which("sops"):
        die("sops binary not found in PATH")
    if not sec_file.exists():
        die(f"secrets file not found: {sec_file}")

    meta = parse_yaml_meta(sec_file)
    key_exists = group in meta and any(k == key for k, _ in meta[group])
    allow_keep = key_exists and (message is not None or expires_arg is not None)

    if sys.stdin.isatty():
        prompt = (
            f"Value for {group}.{key} (Enter to keep existing): "
            if allow_keep
            else f"Value for {group}.{key}: "
        )
        val = getpass.getpass(prompt)
    else:
        val = sys.stdin.read().rstrip("\r\n")

    if not val:
        if allow_keep:
            updates: list[str] = []
            if message is not None:
                set_yaml_key_comment(sec_file, group, key, message)
                has_comment = any(ln.strip() for ln in message.splitlines())
                updates.append(f"{'Updated' if has_comment else 'Cleared'} comment")
            if expires_arg is not None:
                if parsed_expiry is not None:
                    set_key_expiry(sec_file, key, parsed_expiry)
                    updates.append(f"Updated expiry ({parsed_expiry})")
                else:
                    clear_key_expiry(sec_file, key)
                    updates.append("Cleared expiry")
            print(f"{'; '.join(updates)} for {group}.{key}")
            return 0
        die("refusing to store empty value")

    if group in meta:
        index_expr = f"[{json.dumps(group)}][{json.dumps(key)}]"
        stdin_payload = json.dumps(val)
    else:
        index_expr = f"[{json.dumps(group)}]"
        stdin_payload = json.dumps({key: val})

    proc = subprocess.run(
        ["sops", "set", "--value-stdin", str(sec_file), index_expr],
        input=stdin_payload,
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops set exited with {proc.returncode}"
        die(f"failed to update {group}.{key}: {err}")

    if message is not None:
        set_yaml_key_comment(sec_file, group, key, message)
    if expires_arg is not None:
        if parsed_expiry is not None:
            set_key_expiry(sec_file, key, parsed_expiry)
        else:
            clear_key_expiry(sec_file, key)
    elif key_exists:
        warn_if_rotated_key_expired(sec_file, group, key)

    print(f"Saved {group}.{key} (len={len(val)})")
    return 0


def cmd_unset(args: argparse.Namespace) -> int:
    import json
    import subprocess

    sec_file = get_sec_file()
    group = args.group
    key = args.key

    if not VALID_GROUP_RE.match(group):
        die(f"invalid group name: {group!r}")
    if not VALID_KEY_RE.match(key):
        die(f"invalid key name: {key!r}")

    groups, _, expires = decrypt_all(sec_file)
    if group not in groups or key not in groups[group]:
        die(f"unknown key: {group}.{key}")

    if len(groups[group]) == 1:
        index_expr = f"[{json.dumps(group)}]"
    else:
        index_expr = f"[{json.dumps(group)}][{json.dumps(key)}]"

    proc = subprocess.run(
        ["sops", "unset", str(sec_file), index_expr],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops unset exited with {proc.returncode}"
        die(f"failed to remove {group}.{key}: {err}")

    if key in expires:
        clear_key_expiry(sec_file, key)

    print(f"Removed {group}.{key}")
    return 0


def copy_to_clipboard(value: str) -> str:
    import shutil
    import subprocess

    candidates: list[tuple[str, list[str]]] = []

    def add_candidate(backend: str, cmd: list[str]) -> None:
        item = (backend, cmd)
        if item not in candidates:
            candidates.append(item)

    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        add_candidate("wl-copy", ["wl-copy", "--sensitive"])
        add_candidate("wl-copy", ["wl-copy"])
    if sys.platform == "darwin" and shutil.which("pbcopy"):
        add_candidate("pbcopy", ["pbcopy"])
    if shutil.which("xclip"):
        add_candidate("xclip", ["xclip", "-selection", "clipboard"])
    if shutil.which("xsel"):
        add_candidate("xsel", ["xsel", "--clipboard", "--input"])
    if shutil.which("wl-copy"):
        add_candidate("wl-copy", ["wl-copy", "--sensitive"])
        add_candidate("wl-copy", ["wl-copy"])

    if not candidates:
        die("no clipboard tool found (install wl-copy, xclip, xsel, or pbcopy)")

    last_err = ""
    for backend, cmd in candidates:
        # Clipboard daemons (wl-copy, xclip) fork and keep inherited FDs open;
        # redirect stdout/stderr to DEVNULL so subprocess.run does not block on EOF.
        proc = subprocess.run(
            cmd,
            input=value,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if proc.returncode == 0:
            return backend
        last_err = f"{cmd[0]} exited with {proc.returncode}"
    die(f"clipboard copy failed: {last_err}")
    return ""


def schedule_clipboard_clear(backend: str, value: str, ttl: int) -> None:
    import hashlib
    import subprocess

    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    cleaner_script = (
        "import hashlib, subprocess, sys, time\n"
        "ttl = int(sys.argv[1])\n"
        "backend = sys.argv[2]\n"
        "expected = sys.argv[3]\n"
        "time.sleep(ttl)\n"
        "readers = {\n"
        "    'wl-copy': ['wl-paste', '-n'],\n"
        "    'pbcopy': ['pbpaste'],\n"
        "    'xclip': ['xclip', '-o', '-selection', 'clipboard'],\n"
        "    'xsel': ['xsel', '-ob'],\n"
        "}\n"
        "read_cmd = readers.get(backend)\n"
        "if not read_cmd:\n"
        "    sys.exit(0)\n"
        "try:\n"
        "    cur = subprocess.run(read_cmd, capture_output=True)\n"
        "except OSError:\n"
        "    sys.exit(0)\n"
        "if cur.returncode != 0:\n"
        "    sys.exit(0)\n"
        "if hashlib.sha256(cur.stdout).hexdigest() != expected:\n"
        "    sys.exit(0)\n"
        "if backend == 'wl-copy':\n"
        "    subprocess.run(['wl-copy', '--clear'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "elif backend == 'pbcopy':\n"
        "    subprocess.run(['pbcopy'], input=b'', stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "elif backend == 'xclip':\n"
        "    subprocess.run(['xclip', '-selection', 'clipboard'], input=b'', stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "elif backend == 'xsel':\n"
        "    subprocess.run(['xsel', '-bc'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
    )
    subprocess.Popen(
        [sys.executable, "-c", cleaner_script, str(ttl), backend, digest],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def cmd_get(args: argparse.Namespace) -> int:
    if args.ttl < 0:
        die("--ttl must be non-negative", code=2)
    if args.ttl > 0 and not args.clip:
        die("--ttl requires -c/--clip", code=2)

    if not args.clip and not args.print:
        print(
            "sec get: specify -c/--clip to copy to clipboard, --print to display in an interactive terminal, "
            "or use 'sec run <group|KEY> -- <cmd...>'",
            file=sys.stderr,
        )
        return 2

    if args.print and not args.clip and not sys.stdout.isatty():
        print(
            "sec get: refusing --print on non-TTY stdout; use '-c' to copy or 'sec run <group|KEY> -- <cmd...>'",
            file=sys.stderr,
        )
        return 2

    sec_file = get_sec_file()
    groups, flat, expires = decrypt_all(sec_file)
    target = args.target

    if "." in target:
        group, key = target.split(".", 1)
        if group not in groups or key not in groups[group]:
            die(f"unknown key: {target}")
        val = groups[group][key]
    elif target in flat:
        key = target
        _, val = flat[target]
    else:
        die(f"unknown key: {target}")

    if key in expires:
        from datetime import datetime, timezone

        if is_expired_iso(expires[key], datetime.now(timezone.utc)):
            print(f"sec: warning: {key} is expired", file=sys.stderr)

    if args.clip:
        backend = copy_to_clipboard(val)
        if args.ttl > 0:
            schedule_clipboard_clear(backend, val, args.ttl)
            print(f"Copied {key} to clipboard (clears in {args.ttl}s).", file=sys.stderr)
        else:
            print(f"Copied {key} to clipboard.", file=sys.stderr)
        return 0

    sys.stdout.write(val + "\n")
    sys.stdout.flush()
    return 0


def build_scoped_env(
    flat: dict[str, tuple[str, str]],
    selected: dict[str, str],
) -> dict[str, str]:
    """Return an environment with all other managed secrets scrubbed and only selected keys set."""
    child_env = os.environ.copy()
    for k in flat:
        child_env.pop(k, None)
    child_env.update(selected)
    return child_env


def build_redactor(selected: dict[str, str]) -> tuple[re.Pattern[bytes] | None, dict[bytes, bytes], int]:
    import base64
    import urllib.parse

    patterns: dict[bytes, bytes] = {}
    for key, val in selected.items():
        if len(val) < 6:
            continue
        replacement = f"[REDACTED:{key}]".encode("utf-8")
        candidates = [val.encode("utf-8")]
        quoted = urllib.parse.quote(val, safe="")
        if quoted != val:
            candidates.append(quoted.encode("utf-8"))
        if len(val) >= 8:
            candidates.append(base64.b64encode(val.encode("utf-8")))
        for pat in candidates:
            if pat not in patterns:
                patterns[pat] = replacement

    if not patterns:
        return None, {}, 0

    ordered = sorted(patterns.keys(), key=len, reverse=True)
    regex = re.compile(b"|".join(re.escape(p) for p in ordered))
    max_len = len(ordered[0])
    return regex, patterns, max_len


def stream_redacted(
    pipe,
    dest_fd: int,
    regex: re.Pattern[bytes] | None,
    repl_map: dict[bytes, bytes],
    max_pat_len: int,
) -> None:
    src_fd = pipe.fileno()
    buf = b""
    tail_len = max(0, max_pat_len - 1)

    def repl(match: re.Match[bytes]) -> bytes:
        return repl_map[match.group(0)]

    def write_all(data: bytes) -> None:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(dest_fd, view[written:])

    try:
        while True:
            chunk = os.read(src_fd, 4096)
            if not chunk:
                break
            buf += chunk
            if regex is not None:
                buf = regex.sub(repl, buf)
            if tail_len == 0:
                if buf:
                    write_all(buf)
                    buf = b""
            elif len(buf) > tail_len:
                flush_len = len(buf) - tail_len
                write_all(buf[:flush_len])
                buf = buf[flush_len:]

        if buf:
            if regex is not None:
                buf = regex.sub(repl, buf)
            write_all(buf)
    finally:
        pipe.close()


def cmd_run(args: argparse.Namespace) -> int:
    import signal
    import subprocess
    import threading

    cmd = split_run_command(args.cmd)
    sec_file = get_sec_file()
    groups, flat, expires = decrypt_all(sec_file)
    selected, _ = filter_expired_selected(resolve_targets(args.targets, groups, flat), expires)

    child_env = build_scoped_env(flat, selected)
    regex, repl_map, max_pat_len = build_redactor(selected)

    try:
        proc = subprocess.Popen(
            cmd,
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError:
        die(f"command not found: {cmd[0]}", code=127)
    except PermissionError:
        die(f"permission denied: {cmd[0]}", code=126)

    def forward_signal(signum: int, _frame) -> None:
        if proc.poll() is None:
            proc.send_signal(signum)

    old_int = signal.signal(signal.SIGINT, forward_signal)
    old_term = signal.signal(signal.SIGTERM, forward_signal)

    t_out = threading.Thread(
        target=stream_redacted,
        args=(proc.stdout, sys.stdout.fileno(), regex, repl_map, max_pat_len),
        daemon=True,
    )
    t_err = threading.Thread(
        target=stream_redacted,
        args=(proc.stderr, sys.stderr.fileno(), regex, repl_map, max_pat_len),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    try:
        rc = proc.wait()
        t_out.join()
        t_err.join()
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)

    return rc


def run_exec(targets: str, raw_cmd: list[str]) -> int:
    cmd = split_run_command(raw_cmd)
    sec_file = os.path.expanduser(os.environ.get("SEC_FILE") or DEFAULT_SEC_FILE_STR)
    groups, flat, expires = decrypt_all(sec_file)
    selected, _ = filter_expired_selected(resolve_targets(targets, groups, flat), expires)

    child_env = build_scoped_env(flat, selected)
    try:
        os.execvpe(cmd[0], cmd, child_env)
    except FileNotFoundError:
        die(f"command not found: {cmd[0]}", code=127)
    except PermissionError:
        die(f"permission denied: {cmd[0]}", code=126)
    return 0


def cmd_exec(args: argparse.Namespace) -> int:
    return run_exec(args.targets, args.cmd)


def resolve_meta_keys(
    spec: str,
    meta: dict[str, list[tuple[str, str]]],
) -> list[str]:
    tokens = [tok.strip() for tok in spec.split(",")]
    if not spec.strip() or any(not tok for tok in tokens):
        die(f"invalid target specification: {spec!r}")

    group_keys: dict[str, list[str]] = {
        grp: [k for k, _ in items] for grp, items in meta.items()
    }
    flat_keys: set[str] = {k for keys in group_keys.values() for k in keys}

    selected: list[str] = []
    for tok in tokens:
        if tok == "all":
            for keys in group_keys.values():
                selected.extend(keys)
        elif "." in tok:
            group, key = tok.split(".", 1)
            if group not in group_keys or key not in group_keys[group]:
                die(f"unknown secret target: {tok}")
            selected.append(key)
        elif tok in group_keys:
            selected.extend(group_keys[tok])
        elif tok in flat_keys:
            selected.append(tok)
        else:
            die(f"unknown group or key: {tok}")

    return list(dict.fromkeys(selected))


def cmd_env(args: argparse.Namespace) -> int:
    import shlex

    sec_file = get_sec_file()

    if args.unset:
        spec = ",".join(args.targets) if args.targets else "all"
        meta = parse_yaml_meta(sec_file)
        keys = resolve_meta_keys(spec, meta)
        if keys:
            print("unset " + " ".join(shlex.quote(k) for k in keys))
        if sys.stdout.isatty():
            print(
                f'Note: stdout is a terminal, so nothing was unset in your shell. '
                f'Run: eval "$(sec env --unset {spec})" (or \'sec clear\' with \'sec hook\').',
                file=sys.stderr,
            )
        else:
            active = [k for k in keys if k in os.environ]
            if active:
                print(f"Cleared from shell: {', '.join(active)}", file=sys.stderr)
            else:
                print("No active sec variables were set.", file=sys.stderr)
        return 0

    if not args.export and os.environ.get("DIRENV_IN_ENVRC") != "1":
        print(
            'sec env: prints shell exports for eval — intended for direnv (.envrc: eval "$(sec env <targets>)"). '
            'For current shell use eval "$(sec env --export <targets>)" or \'sec use <targets>\'; '
            "for single commands use 'sec run <targets> -- <cmd...>'.",
            file=sys.stderr,
        )
        return 2

    if not args.targets:
        die("missing targets (expected: sec env [--export|--unset] <group|KEY,...>)")

    spec = ",".join(args.targets)
    groups, flat, expires = decrypt_all(sec_file)
    selected, _ = filter_expired_selected(resolve_targets(spec, groups, flat), expires)

    for key, val in selected.items():
        print(f"export {key}={shlex.quote(val)}")

    if args.export:
        if sys.stdout.isatty():
            print(
                f'Note: stdout is a terminal, so nothing was exported to your shell. '
                f'Run: eval "$(sec env --export {spec})" (or \'sec use {spec}\' with \'sec hook\').',
                file=sys.stderr,
            )
        elif selected:
            print(
                f"Exported to shell: {', '.join(selected.keys())} (run 'sec clear' to unset)",
                file=sys.stderr,
            )
        else:
            print("No keys matched.", file=sys.stderr)
    return 0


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
        """sec() {
  local _sec_sub="${1:-}"
  local _sec_out
  case "$_sec_sub" in
    use)
      shift
      _sec_out="$(command sec env --export "$@")" || return $?
      eval "$_sec_out"
      ;;
    clear)
      shift
      _sec_out="$(command sec env --unset "$@")" || return $?
      eval "$_sec_out"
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
    "$_sec_bin" "$@"
  fi
}}"""
        )
    if shell == "zsh":
        print(
            r"""
_sec_targets() {
  local _f="${SEC_FILE:-$HOME/.config/secrets/env.sops.yaml}"
  [[ -r "$_f" ]] || return 0
  awk '/^sops:/{exit} /^_sec_expires:/{skip=1; next} /^[A-Za-z0-9_-]+:/{skip=0; sub(/:.*/,""); print; next} !skip && /^  +["'\'']?[A-Za-z_][A-Za-z0-9_]*["'\'']?:/{gsub(/^ +|["'\'']|:.*/,""); print}' "$_f" 2>/dev/null
}

_sec() {
  local -a subcmds targets
  subcmds=(
    'init:Initialize age keypair and encrypted secrets file'
    'ls:List groups, keys, and comments'
    'set:Set or rotate a key'
    'unset:Remove a key'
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
    run|exec|env|use|clear|shell|get|ls|list)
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
_sec_targets() {
  local _f="${SEC_FILE:-$HOME/.config/secrets/env.sops.yaml}"
  [ -r "$_f" ] || return 0
  awk '/^sops:/{exit} /^_sec_expires:/{skip=1; next} /^[A-Za-z0-9_-]+:/{skip=0; sub(/:.*/,""); print; next} !skip && /^  +["'\'']?[A-Za-z_][A-Za-z0-9_]*["'\'']?:/{gsub(/^ +|["'\'']|:.*/,""); print}' "$_f" 2>/dev/null
}

_sec_complete() {
  local cur subcmd targets
  cur="${COMP_WORDS[COMP_CWORD]}"
  subcmd="${COMP_WORDS[1]:-}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "init ls set unset edit get run exec env hook use clear shell shim import check" -- "$cur") )
    return 0
  fi
  case "$subcmd" in
    shim)
      if [ "$COMP_CWORD" -ge 3 ] && [[ "${COMP_WORDS[2]:-}" != -* ]]; then
        targets="$(_sec_targets)"
        COMPREPLY=( $(compgen -W "$targets" -- "$cur") )
      fi
      ;;
    run|exec|env|use|clear|shell|get|ls|list)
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


def cmd_hook(args: argparse.Namespace) -> int:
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


def cmd_use(_args: argparse.Namespace) -> int:
    print(
        "sec use: shell hook is not active; add 'eval \"$(sec hook zsh)\"' (or bash) to your shell rc, "
        "or run: eval \"$(sec env --export <targets>)\"",
        file=sys.stderr,
    )
    return 2


def cmd_clear(_args: argparse.Namespace) -> int:
    print(
        "sec clear: shell hook is not active; add 'eval \"$(sec hook zsh)\"' (or bash) to your shell rc, "
        "or run: eval \"$(sec env --unset all)\"",
        file=sys.stderr,
    )
    return 2


def default_shim_bin_dir() -> pathlib.Path:
    import pathlib

    return pathlib.Path(os.environ.get("XDG_BIN_HOME") or "~/.local/bin").expanduser()


def read_shim_target(path: pathlib.Path) -> str | None:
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
            if os.path.realpath(cand) != self_real:
                real_bin = cand
                break

    if not real_bin:
        die(f"{tool_name}: underlying binary not found in PATH", code=127)

    sec_file = os.path.expanduser(os.environ.get("SEC_FILE") or DEFAULT_SEC_FILE_STR)
    age_key_file = os.path.expanduser(os.environ.get("SOPS_AGE_KEY_FILE") or DEFAULT_AGE_KEY_FILE_STR)
    has_age = "SOPS_AGE_KEY" in os.environ or os.path.exists(age_key_file)
    if os.path.isfile(sec_file) and os.access(sec_file, os.R_OK) and has_age and shutil.which("sops"):
        groups, flat, expires = decrypt_all(sec_file)
        selected, _ = filter_expired_selected(resolve_targets(target_spec, groups, flat), expires)
        child_env = build_scoped_env(flat, selected)
        try:
            os.execvpe(real_bin, [real_bin, *tool_args], child_env)
        except FileNotFoundError:
            die(f"command not found: {real_bin}", code=127)
        except PermissionError:
            die(f"permission denied: {real_bin}", code=126)

    try:
        os.execv(real_bin, [real_bin, *tool_args])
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
    meta = parse_yaml_meta(sec_file)
    resolve_meta_keys(spec, meta)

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

    tmp_shim: pathlib.Path | None = None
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


def cmd_shim(args: argparse.Namespace) -> int:
    if args.remove:
        if args.tool or args.targets:
            die("cannot combine -d/--rm with positional arguments", code=2)
        return shim_rm(args.remove, args.bin_dir)
    if args.tool is None:
        return shim_ls(args.bin_dir)
    if not args.targets:
        die("missing targets (expected: sec shim <tool> <targets...>)", code=2)
    return shim_add(args.tool, args.targets, args.bin_dir, args.force)


def parse_env_assignments(text: str) -> list[tuple[str, str, bool]]:
    """Parse KEY=VALUE / export KEY=VALUE lines into (key, value, warn_dollar)."""
    items: list[tuple[str, str, bool]] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = IMPORT_LINE_RE.match(raw_line)
        if not m:
            continue
        key, raw_rhs = m.group(1), m.group(2).strip()
        warn_dollar = False
        if len(raw_rhs) >= 2 and raw_rhs[0] == "'" and raw_rhs[-1] == "'":
            val = raw_rhs[1:-1]
        elif len(raw_rhs) >= 2 and raw_rhs[0] == '"' and raw_rhs[-1] == '"':
            inner = raw_rhs[1:-1]
            val = inner.replace(r'\"', '"').replace(r"\\", "\\")
            warn_dollar = "$" in val
        else:
            val = raw_rhs
            warn_dollar = "$" in val
        if val:
            items.append((key, val, warn_dollar))
    return items


def cmd_import(args: argparse.Namespace) -> int:
    import json
    import pathlib
    import shutil
    import subprocess

    group = args.group
    if not VALID_GROUP_RE.match(group):
        die(f"invalid group name: {group!r}")
    if group in RESERVED_GROUPS:
        die(f"reserved group name: {group!r}")
    if not shutil.which("sops"):
        die("sops binary not found in PATH")

    sec_file = get_sec_file()
    if not sec_file.exists():
        die(f"secrets file not found: {sec_file}")

    if args.file == "-":
        raw_text = sys.stdin.read()
    else:
        src_path = pathlib.Path(args.file).expanduser()
        if not src_path.is_file():
            die(f"source file not found: {src_path}")
        raw_text = src_path.read_text(encoding="utf-8")

    parsed = parse_env_assignments(raw_text)
    parsed_map: dict[str, tuple[str, bool]] = {}
    for k, v, warn_dollar in parsed:
        parsed_map[k] = (v, warn_dollar)

    if args.keys:
        requested = [tok.strip() for tok in args.keys.split(",") if tok.strip()]
        if not requested:
            die("--keys must contain at least one key name")
        filtered: dict[str, tuple[str, bool]] = {}
        for req in requested:
            if req not in parsed_map:
                print(f"Warning: {req} not found in source file", file=sys.stderr)
            else:
                filtered[req] = parsed_map[req]
        parsed_map = filtered

    meta = parse_yaml_meta(sec_file)
    existing_map = {k: g for g, entries in meta.items() for k, _ in entries}

    to_import: dict[str, str] = {}
    skipped_existing: list[str] = []

    for key, (val, warn_dollar) in parsed_map.items():
        if warn_dollar:
            print(f"Warning: {key} contains '$' (not shell-expanded)", file=sys.stderr)
        if key in existing_map:
            if existing_map[key] != group:
                print(
                    f"Skipping {key}: already exists in group '{existing_map[key]}'",
                    file=sys.stderr,
                )
                continue
            if not args.overwrite:
                skipped_existing.append(key)
                continue
        to_import[key] = val

    if args.dry_run:
        names = ", ".join(to_import.keys()) if to_import else "none"
        print(
            f"Dry run for group '{group}': would import {len(to_import)} key(s) ({names}), "
            f"skipped {len(skipped_existing)} existing."
        )
        return 0

    if not to_import:
        print(f"Imported 0 key(s) into '{group}' (skipped {len(skipped_existing)} existing).")
        return 0

    env = sops_env()
    if group not in meta:
        proc = subprocess.run(
            ["sops", "set", "--value-stdin", str(sec_file), f"[{json.dumps(group)}]"],
            input=json.dumps(to_import),
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            err = proc.stderr.strip() or f"sops set exited with {proc.returncode}"
            die(f"failed to import into {group}: {err}")
    else:
        for key, val in to_import.items():
            proc = subprocess.run(
                [
                    "sops",
                    "set",
                    "--value-stdin",
                    str(sec_file),
                    f"[{json.dumps(group)}][{json.dumps(key)}]",
                ],
                input=json.dumps(val),
                env=env,
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                err = proc.stderr.strip() or f"sops set exited with {proc.returncode}"
                die(f"failed to import {group}.{key}: {err}")

    suffix = f" (skipped {len(skipped_existing)} existing)" if skipped_existing else ""
    print(f"Imported {len(to_import)} key(s) into '{group}': {', '.join(to_import.keys())}{suffix}")
    return 0


def cmd_shell(args: argparse.Namespace) -> int:
    spec = ",".join(args.targets)
    sec_file = get_sec_file()
    groups, flat, expires = decrypt_all(sec_file)
    selected, _ = filter_expired_selected(resolve_targets(spec, groups, flat), expires)

    child_env = build_scoped_env(flat, selected)
    child_env["SEC_SHELL"] = spec
    shell = os.environ.get("SHELL") or "/bin/sh"
    keys_label = ", ".join(selected.keys()) if selected else "(none)"
    print(
        f"Entering subshell with: {keys_label} (type 'exit' or Ctrl-D to clear)",
        file=sys.stderr,
    )
    try:
        os.execvpe(shell, [shell], child_env)
    except FileNotFoundError:
        die(f"shell not found: {shell}", code=127)
    except PermissionError:
        die(f"permission denied: {shell}", code=126)
    return 0


def cmd_check(_args: argparse.Namespace) -> int:
    import shutil
    import stat

    errors: list[str] = []
    sec_file = get_sec_file()
    age_key_file = get_age_key_file()
    sops_cfg = sec_file.parent / ".sops.yaml"

    if not shutil.which("sops"):
        errors.append("sops binary not found in PATH")

    if not age_key_file.exists():
        errors.append(f"age key file missing: {age_key_file}")
    else:
        mode = stat.S_IMODE(age_key_file.stat().st_mode)
        if mode != 0o600:
            errors.append(f"age key file permissions must be 0600, got {oct(mode)}: {age_key_file}")

    if not sops_cfg.exists():
        errors.append(f"sops config missing: {sops_cfg}")

    if not sec_file.exists():
        errors.append(f"secrets file missing: {sec_file}")
    else:
        mode = stat.S_IMODE(sec_file.stat().st_mode)
        if mode != 0o600:
            errors.append(f"secrets file permissions must be 0600, got {oct(mode)}: {sec_file}")

    if errors:
        for err in errors:
            print(f"sec check: ERROR: {err}", file=sys.stderr)
        return 1

    meta = parse_yaml_meta(sec_file)
    groups, flat, expires = decrypt_all(sec_file)

    for grp, mapping in groups.items():
        for k, v in mapping.items():
            if not isinstance(v, str) or not v:
                errors.append(f"empty or non-string value for {grp}.{k}")

    meta_groups = {g: [k for k, _ in items] for g, items in meta.items()}
    dec_groups = {g: list(mapping.keys()) for g, mapping in groups.items()}
    if list(meta_groups.keys()) != list(dec_groups.keys()):
        errors.append(
            f"plaintext group headers {list(meta_groups.keys())} != decrypted groups {list(dec_groups.keys())}"
        )
    else:
        for g in meta_groups:
            if set(meta_groups[g]) != set(dec_groups[g]) or len(meta_groups[g]) != len(dec_groups[g]):
                errors.append(
                    f"key mismatch in group '{g}': metadata={meta_groups[g]} vs decrypted={dec_groups[g]}"
                )

    raw_exp_keys = parse_raw_expiry_keys(sec_file)
    if raw_exp_keys != set(expires.keys()):
        errors.append(
            f"plaintext expiry keys {sorted(raw_exp_keys)} != decrypted expiry keys {sorted(expires.keys())}"
        )

    expired_count = 0
    if expires:
        from datetime import datetime, timezone

        now_utc = datetime.now(timezone.utc)
        for k, exp_iso in expires.items():
            if k not in flat:
                errors.append(f"orphaned expiration entry in {EXPIRES_SECTION}: {k}")
            elif parse_iso_utc(exp_iso) is None:
                errors.append(f"invalid expiration timestamp for {k}: {exp_iso!r}")
            elif is_expired_iso(exp_iso, now_utc):
                expired_count += 1

    if errors:
        for err in errors:
            print(f"sec check: ERROR: {err}", file=sys.stderr)
        return 1

    suffix = f" ({expired_count} expired)" if expired_count else ""
    print(f"OK: {len(groups)} groups, {len(flat)} keys{suffix}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    import argparse

    parser = argparse.ArgumentParser(
        prog="sec",
        description="Manage encrypted sops/age environment variables and inject them per command.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_init = sub.add_parser("init", help="Initialize age keypair, .sops.yaml, and encrypted secrets file")
    p_init.add_argument("--force", action="store_true", help="Overwrite .sops.yaml and secrets file (keeps existing age key)")
    p_init.set_defaults(func=cmd_init)

    p_ls = sub.add_parser("ls", aliases=["list"], help="List groups, keys, and comments (never prints values)")
    p_ls.add_argument("group", nargs="?", help="Optional group filter")
    p_ls.add_argument("--json", action="store_true", help="Output JSON")
    p_ls.add_argument("--no-decrypt", action="store_true", help="Read encrypted file only without decrypting comments")
    p_ls.set_defaults(func=cmd_ls)

    p_edit = sub.add_parser("edit", help="Edit encrypted secrets file with sops")
    p_edit.set_defaults(func=cmd_edit)

    p_set = sub.add_parser("set", help="Set or rotate a single key in a group")
    p_set.add_argument("group", help="Group name (e.g. llm, ops, app)")
    p_set.add_argument("key", help="Environment variable name")
    p_set.add_argument(
        "-m",
        "--message",
        default=None,
        metavar="COMMENT",
        help="Set or update key comment shown by 'sec ls' (pass '' to clear)",
    )
    p_set.add_argument(
        "-e",
        "--expires",
        default=None,
        metavar="TIME",
        help="Expiration duration or timestamp (e.g. 12h, 7d, 2026-12-31, or 'never' to clear)",
    )
    p_set.set_defaults(func=cmd_set)

    p_unset = sub.add_parser("unset", aliases=["rm"], help="Remove a key from a group")
    p_unset.add_argument("group", help="Group name (e.g. llm, ops, app)")
    p_unset.add_argument("key", help="Environment variable name")
    p_unset.set_defaults(func=cmd_unset)

    p_get = sub.add_parser("get", help="Copy a secret to clipboard (-c) or print with --print on TTY")
    mode_grp = p_get.add_mutually_exclusive_group()
    mode_grp.add_argument("-c", "--clip", action="store_true", help="Copy secret to clipboard")
    mode_grp.add_argument("--print", action="store_true", help="Print secret to interactive TTY stdout")
    p_get.add_argument(
        "--ttl",
        type=int,
        default=0,
        metavar="SECONDS",
        help="Clear clipboard after N seconds if unchanged (with -c)",
    )
    p_get.add_argument("target", help="KEY or group.KEY")
    p_get.set_defaults(func=cmd_get)

    p_run = sub.add_parser("run", help="Run a command with selected secrets injected and stdout/stderr redacted")
    p_run.add_argument("targets", help="Comma-separated groups, keys, group.KEY, or 'all'")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (after --)")
    p_run.set_defaults(func=cmd_run)

    p_exec = sub.add_parser("exec", help="Exec directly into a command with selected secrets injected")
    p_exec.add_argument("targets", help="Comma-separated groups, keys, group.KEY, or 'all'")
    p_exec.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (after --)")
    p_exec.set_defaults(func=cmd_exec)

    p_env = sub.add_parser(
        "env",
        help='Print shell export/unset statements for eval (used by .envrc or \'eval "$(sec env --export ...)"\')',
    )
    env_mode = p_env.add_mutually_exclusive_group()
    env_mode.add_argument(
        "--export",
        action="store_true",
        help='Print export lines to load into current shell via eval "$(sec env --export <targets>)"',
    )
    env_mode.add_argument(
        "--unset",
        action="store_true",
        help='Print unset lines to clear current shell via eval "$(sec env --unset [targets])"',
    )
    p_env.add_argument("targets", nargs="*", help="Comma-separated groups, keys, group.KEY, or 'all'")
    p_env.set_defaults(func=cmd_env)

    p_hook = sub.add_parser("hook", help="Print shell wrapper, completions, and optional tool functions")
    p_hook.add_argument("shell", choices=["zsh", "bash"], help="Target shell")
    p_hook.add_argument(
        "-w",
        "--wrap",
        action="append",
        default=[],
        metavar="TOOL:TARGETS",
        help="Generate a shell wrapper function for TOOL injecting TARGETS (repeatable)",
    )
    p_hook.set_defaults(func=cmd_hook)

    p_use = sub.add_parser("use", help="Export targets into current shell (requires 'eval \"$(sec hook <shell>)\"')")
    p_use.add_argument("targets", nargs="+", help="Groups, keys, group.KEY, or 'all'")
    p_use.set_defaults(func=cmd_use)

    p_clear = sub.add_parser("clear", help="Unset exported targets from current shell (requires shell hook)")
    p_clear.add_argument("targets", nargs="*", help="Optional groups/keys to unset (default: all)")
    p_clear.set_defaults(func=cmd_clear)

    p_shell = sub.add_parser("shell", help="Spawn a temporary subshell with selected secrets injected")
    p_shell.add_argument("targets", nargs="+", help="Groups, keys, group.KEY, or 'all'")
    p_shell.set_defaults(func=cmd_shell)

    p_shim = sub.add_parser("shim", help="List, create, or remove PATH wrapper shims that exec with scoped keys")
    p_shim.add_argument("tool", nargs="?", help="CLI executable name (omit to list shims)")
    p_shim.add_argument("targets", nargs="*", help="Groups, keys, group.KEY, or 'all'")
    p_shim.add_argument("-d", "--rm", dest="remove", metavar="TOOL", help="Remove a shim created by sec")
    p_shim.add_argument("--bin-dir", default=str(default_shim_bin_dir()), help="Target shim directory")
    p_shim.add_argument("--force", action="store_true", help="Overwrite an existing non-shim file")
    p_shim.set_defaults(func=cmd_shim)

    p_import = sub.add_parser("import", help="Import KEY=VALUE entries from a dotenv or shell file")
    p_import.add_argument("group", help="Target group name")
    p_import.add_argument("file", help="Path to source file (or '-' for stdin)")
    p_import.add_argument("--keys", help="Comma-separated subset of keys to import")
    p_import.add_argument("--dry-run", action="store_true", help="Show what would be imported without writing")
    p_import.add_argument("--overwrite", action="store_true", help="Overwrite existing keys in the target group")
    p_import.set_defaults(func=cmd_import)

    p_check = sub.add_parser("check", help="Validate key permissions, encryption, and metadata consistency")
    p_check.set_defaults(func=cmd_check)

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv:
        subcmd = raw_argv[0]
        if subcmd == "_shim":
            return cmd_shim_exec(raw_argv[1:])
        if subcmd == "_edit-comment":
            return cmd_edit_comment(raw_argv[1:])
        if subcmd == "hook":
            rc = try_fast_hook(raw_argv[1:])
            if rc is not None:
                return rc
        elif subcmd == "exec" and len(raw_argv) >= 2 and not raw_argv[1].startswith("-"):
            return run_exec(raw_argv[1], raw_argv[2:])
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
