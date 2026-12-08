"""Secret injection runtime commands: run, exec, env, and shell."""

from __future__ import annotations

import os
import re
import sys

from .common import (
    DEFAULT_SEC_FILE_STR,
    LINKS_SECTION,
    die,
    get_age_key_file,
    get_sec_file,
    parse_raw_section_keys,
)
from .expiry import filter_expired_selected
from .store import (
    build_scoped_env,
    decrypt_all,
    parse_yaml_meta,
    resolve_meta_keys,
    resolve_targets,
    split_run_command,
)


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


def cmd_run(args) -> int:
    import signal
    import subprocess
    import threading

    cmd = split_run_command(args.cmd)
    sec_file = get_sec_file()
    groups, flat, expires, links = decrypt_all(sec_file)
    selected, _ = filter_expired_selected(resolve_targets(args.targets, groups, flat, links), expires)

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
    groups, flat, expires, links = decrypt_all(sec_file)
    selected, _ = filter_expired_selected(resolve_targets(targets, groups, flat, links), expires)

    child_env = build_scoped_env(flat, selected)
    try:
        os.execvpe(cmd[0], cmd, child_env)
    except FileNotFoundError:
        die(f"command not found: {cmd[0]}", code=127)
    except PermissionError:
        die(f"permission denied: {cmd[0]}", code=126)
    return 0


def cmd_exec(args) -> int:
    return run_exec(args.targets, args.cmd)


def cmd_env(args) -> int:
    import shlex

    sec_file = get_sec_file()

    if args.unset:
        import shutil

        spec = ",".join(args.targets) if args.targets else "all"
        meta = parse_yaml_meta(sec_file)
        raw_link_groups = parse_raw_section_keys(sec_file, LINKS_SECTION)
        links: dict[str, list[str]] | None = None
        if (
            raw_link_groups
            and shutil.which("sops")
            and ("SOPS_AGE_KEY" in os.environ or get_age_key_file().exists())
        ):
            _, _, _, links = decrypt_all(sec_file)
        keys = resolve_meta_keys(spec, meta, links=links, link_groups=raw_link_groups)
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
    groups, flat, expires, links = decrypt_all(sec_file)
    selected, _ = filter_expired_selected(resolve_targets(spec, groups, flat, links), expires)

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


def cmd_shell(args) -> int:
    spec = ",".join(args.targets)
    sec_file = get_sec_file()
    groups, flat, expires, links = decrypt_all(sec_file)
    selected, _ = filter_expired_selected(resolve_targets(spec, groups, flat, links), expires)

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
