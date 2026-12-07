"""Shared constants, regex patterns, path helpers, and error reporting."""

from __future__ import annotations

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
