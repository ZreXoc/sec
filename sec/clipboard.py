"""Clipboard retrieval and TTY secret display (`sec get`)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


_CLEAR_COMMANDS = {
    "wl-copy": (["wl-paste", "-n"], ["wl-copy", "--clear"]),
    "pbcopy": (["pbpaste"], ["pbcopy"]),
    "xclip": (["xclip", "-o", "-selection", "clipboard"], ["xclip", "-selection", "clipboard"]),
    "xsel": (["xsel", "-ob"], ["xsel", "-bc"]),
}


def _clipboard_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("SOPS_AGE_KEY", None)
    return env


def copy_to_clipboard(value: str, *, require_reader: bool = False) -> str:
    from .common import die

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
    if require_reader:
        candidates = [
            (backend, cmd)
            for backend, cmd in candidates
            if shutil.which(_CLEAR_COMMANDS[backend][0][0])
        ]
        if not candidates:
            die("--ttl requires a read-capable clipboard backend")

    env = _clipboard_env()
    data = value.encode("utf-8")
    last_err = ""
    for backend, cmd in candidates:
        # Clipboard daemons (wl-copy, xclip) fork and keep inherited FDs open;
        # redirect stdout/stderr to DEVNULL so subprocess.run does not block on EOF.
        proc = subprocess.run(
            cmd,
            input=data,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        if proc.returncode == 0:
            return backend
        last_err = f"{cmd[0]} exited with {proc.returncode}"
    die(f"clipboard copy failed: {last_err}")
    return ""


def _clear_if_unchanged(backend: str, ttl: int, expected: bytes) -> None:
    read_cmd, clear_cmd = _CLEAR_COMMANDS[backend]
    time.sleep(ttl)
    try:
        current = subprocess.run(read_cmd, capture_output=True)
        if current.returncode == 0 and hashlib.sha256(current.stdout).digest() == expected:
            subprocess.run(
                clear_cmd, input=b"", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
    except OSError:
        # The clipboard tool can disappear or become unavailable before the TTL.
        return


def schedule_clipboard_clear(backend: str, value: str, ttl: int) -> None:
    from .common import die

    try:
        proc = subprocess.Popen(
            [sys.executable, "-I", str(Path(__file__).resolve()), backend, str(ttl)],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            env=_clipboard_env(),
        )
        assert proc.stdin is not None
        # Send only a fixed-size digest, and keep it out of argv.
        with proc.stdin as pipe:
            pipe.write(hashlib.sha256(value.encode("utf-8")).digest())
    except OSError:
        die("copied to clipboard, but could not schedule clipboard clearing")


def cmd_get(args) -> int:
    from .common import VALID_GROUP_RE, VALID_KEY_RE, die, get_sec_file
    from .expiry import is_expired_iso
    from .store import decrypt_all, resolve_targets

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
    groups, flat, expires, links = decrypt_all(sec_file)
    target = args.target

    if "." in target:
        group, key = target.split(".", 1)
        if not VALID_GROUP_RE.fullmatch(group) or not VALID_KEY_RE.fullmatch(key):
            die(f"unknown key: {target}")
        val = resolve_targets(target, groups, flat, links)[key]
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
        backend = copy_to_clipboard(val, require_reader=args.ttl > 0)
        if args.ttl > 0:
            schedule_clipboard_clear(backend, val, args.ttl)
            print(
                f"Copied {key} to clipboard (scheduled: clears in {args.ttl}s if unchanged; not guaranteed).",
                file=sys.stderr,
            )
        else:
            print(f"Copied {key} to clipboard.", file=sys.stderr)
        return 0

    sys.stdout.write(val + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    _clear_if_unchanged(sys.argv[1], int(sys.argv[2]), sys.stdin.buffer.read())
