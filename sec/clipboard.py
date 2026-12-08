"""Clipboard retrieval and TTY secret display (`sec get`)."""

from __future__ import annotations

import os
import sys

from .common import die, get_sec_file
from .expiry import is_expired_iso
from .links import expand_group_targets
from .store import decrypt_all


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


def cmd_get(args) -> int:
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
        if group in groups and key in groups[group]:
            val = groups[group][key]
        elif group in links:
            resolved = expand_group_targets(group, groups, links)
            if key not in resolved:
                die(f"unknown key: {target}")
            val = resolved[key]
        else:
            die(f"unknown key: {target}")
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
