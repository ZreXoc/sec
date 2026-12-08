"""Shared constants, regex patterns, path helpers, and error reporting."""

from __future__ import annotations

import os
import re
import sys


VERSION = "0.1.0"
DEFAULT_SEC_FILE_STR = "~/.config/secrets/env.sops.yaml"
DEFAULT_AGE_KEY_FILE_STR = "~/.config/sops/age/keys.txt"
EXPIRES_SECTION = "_sec_expires"
LINKS_SECTION = "_sec_links"
RESERVED_GROUPS = frozenset({"sops", EXPIRES_SECTION, LINKS_SECTION})

GROUP_RE = re.compile(r"^([A-Za-z0-9_-]+):\s*(?:\{\}\s*)?(?:#.*)?$")
KEY_RE = re.compile(
    r'^\s{2,}(?:"([A-Za-z_][A-Za-z0-9_]*)"|\'([A-Za-z_][A-Za-z0-9_]*)\'|([A-Za-z_][A-Za-z0-9_]*)):\s'
)
EXPIRES_LINE_RE = re.compile(
    r'^\s{2,}(?:"([A-Za-z_][A-Za-z0-9_]*)"|\'([A-Za-z_][A-Za-z0-9_]*)\'|([A-Za-z_][A-Za-z0-9_]*)):\s*(.+?)\s*$'
)
SECTION_KEY_RE = re.compile(
    r'^\s{2,}(?:"([A-Za-z0-9_-]+)"|\'([A-Za-z0-9_-]+)\'|([A-Za-z0-9_-]+)):\s'
)
SECTION_KV_RE = re.compile(
    r'^\s{2,}(?:"([A-Za-z0-9_-]+)"|\'([A-Za-z0-9_-]+)\'|([A-Za-z0-9_-]+)):\s*(.+?)\s*$'
)


def parse_raw_section_keys(
    sec_file: os.PathLike[str] | str,
    section: str,
) -> set[str]:
    """Return top-level entry names inside a reserved YAML section without decrypting."""
    keys: set[str] = set()
    in_section = False
    with open(sec_file, "r", encoding="utf-8") as handle:
        content = handle.read()
    for raw_line in content.splitlines():
        if raw_line.rstrip() == "sops:":
            break
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line[0].isspace():
            m_grp = GROUP_RE.match(raw_line)
            in_section = bool(m_grp and m_grp.group(1) == section)
            continue
        if in_section:
            m_key = SECTION_KEY_RE.match(raw_line)
            if m_key:
                key = m_key.group(1) or m_key.group(2) or m_key.group(3)
                keys.add(key)
    return keys


def set_section_entry(
    sec_file: os.PathLike[str] | str,
    section: str,
    key: str,
    value: str,
    *,
    err_label: str,
) -> None:
    """Create or update a key inside an encrypted top-level YAML mapping via `sops set`."""
    import json
    import subprocess

    existing_keys = parse_raw_section_keys(sec_file, section)
    if existing_keys:
        index_expr = f"[{json.dumps(section)}][{json.dumps(key)}]"
        stdin_payload = json.dumps(value)
    else:
        index_expr = f"[{json.dumps(section)}]"
        stdin_payload = json.dumps({key: value})

    proc = subprocess.run(
        ["sops", "set", "--value-stdin", str(sec_file), index_expr],
        input=stdin_payload,
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops set exited with {proc.returncode}"
        die(f"failed to set {err_label}: {err}")


def clear_section_entry(
    sec_file: os.PathLike[str] | str,
    section: str,
    key: str,
    *,
    err_label: str,
) -> bool:
    """Remove a key from an encrypted top-level YAML section, deleting the section when empty."""
    import json
    import subprocess

    existing_keys = parse_raw_section_keys(sec_file, section)
    if key not in existing_keys:
        return False

    if len(existing_keys) == 1:
        index_expr = f"[{json.dumps(section)}]"
    else:
        index_expr = f"[{json.dumps(section)}][{json.dumps(key)}]"

    proc = subprocess.run(
        ["sops", "unset", str(sec_file), index_expr],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops unset exited with {proc.returncode}"
        die(f"failed to clear {err_label}: {err}")
    return True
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


def get_sec_file():
    import pathlib

    raw = os.environ.get("SEC_FILE")
    return pathlib.Path(raw or DEFAULT_SEC_FILE_STR).expanduser()


def get_age_key_file():
    import pathlib

    raw = os.environ.get("SOPS_AGE_KEY_FILE")
    return pathlib.Path(raw or DEFAULT_AGE_KEY_FILE_STR).expanduser()


def default_shim_bin_dir():
    import pathlib

    return pathlib.Path(os.environ.get("XDG_BIN_HOME") or "~/.local/bin").expanduser()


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
