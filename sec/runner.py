"""Secret injection runtime commands: run, exec, env, and shell."""

from __future__ import annotations

import os
import re
import sys

from .common import (
    die,
    get_age_key_file,
    get_sec_file,
)
from .deps import find_tool
from .store import (
    build_scoped_env,
    decrypt_all,
    load_selected,
    read_metadata,
    resolve_meta_keys,
    split_run_command,
)
 
 
def build_redactor(selected: dict[str, str]) -> tuple[re.Pattern[bytes] | None, dict]:
    import base64
    import urllib.parse

    trie: dict = {}
    for key, val in selected.items():
        if not val:
            continue
        replacement = f"[REDACTED:{key}]".encode("utf-8")
        raw = val.encode("utf-8")
        candidates = [raw, base64.b64encode(raw)]
        quoted = urllib.parse.quote_from_bytes(raw, safe="")
        if quoted != val:
            candidates.append(quoted.encode("ascii"))
        for pattern in candidates:
            node = trie
            for byte in pattern:
                child = node.get(byte)
                if child is None:
                    node[byte] = child = {}
                node = child
            node.setdefault(None, replacement)

    # Search in C for candidate start bytes; walk the trie only at those starts.
    starts = re.compile(b"[" + re.escape(bytes(trie)) + b"]") if trie else None
    return starts, trie


def stream_redacted(
    pipe,
    dest_fd: int,
    starts: re.Pattern[bytes] | None,
    trie: dict,
) -> None:
    def write_all(data: memoryview) -> None:
        while data:
            written = os.write(dest_fd, data)
            if written == len(data):
                break
            if not written:
                raise OSError("write returned zero bytes")
            data = data[written:]

    try:
        src_fd = pipe.fileno()
        pending = b""
        while True:
            chunk = os.read(src_fd, 4096)
            if not chunk and not pending:
                break
            if starts is None:
                write_all(memoryview(chunk))
                continue

            buf = pending + chunk
            view = memoryview(buf)
            size = len(buf)
            output = None
            pos = consumed = 0
            while match := starts.search(buf, pos):
                pos = end = match.start()
                node = trie
                replacement = None
                while end < size:
                    child = node.get(buf[end])
                    if child is None:
                        break
                    node = child
                    end += 1
                    marker = node.get(None)
                    if marker is not None:
                        replacement = marker
                        match_end = end

                # The None entry ends a match; byte entries may extend it.
                if chunk and end == size and (None not in node or len(node) > 1):
                    break
                if replacement is None:
                    pos += 1
                else:
                    if output is None:
                        output = bytearray()
                    output.extend(view[consumed:pos])
                    output.extend(replacement)
                    pos = consumed = match_end
            else:
                pos = size

            tail = view[consumed:pos]
            if output is None:
                write_all(tail)
            else:
                output.extend(tail)
                write_all(memoryview(output))
            if not chunk:
                break
            pending = buf[pos:]
    finally:
        pipe.close()


def cmd_run(args) -> int:
    import signal
    import subprocess
    import threading

    cmd = split_run_command(args.cmd)
    flat, selected = load_selected(args.targets, strict=args.strict)

    child_env = build_scoped_env(flat, selected)
    redactor = build_redactor(selected)
    stdout_fd, stderr_fd = sys.stdout.fileno(), sys.stderr.fileno()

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

    errors: dict[str, OSError] = {}

    def forward_output(name: str, pipe, dest_fd: int) -> None:
        try:
            stream_redacted(pipe, dest_fd, *redactor)
        except OSError as exc:
            errors[name] = exc

    try:
        threads = [
            threading.Thread(target=forward_output, args=(name, pipe, fd), daemon=True)
            for name, pipe, fd in (
                ("stdout", proc.stdout, stdout_fd),
                ("stderr", proc.stderr, stderr_fd),
            )
        ]
        for thread in threads:
            thread.start()
        rc = proc.wait()
        for thread in threads:
            thread.join()
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)

    for name, exc in errors.items():
        try:
            os.write(stderr_fd, f"sec: {name} redaction failed: {exc}\n".encode())
        except OSError:
            break  # The diagnostics stream is unavailable.

    return 128 - rc if rc < 0 else rc or int(bool(errors))


def run_exec(targets: str, raw_cmd: list[str]) -> int:
    cmd = split_run_command(raw_cmd)
    flat, selected = load_selected(targets)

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
        spec = ",".join(args.targets) if args.targets else "all"
        meta, raw_link_groups = read_metadata(sec_file)
        links: dict[str, list[str]] | None = None
        if (
            raw_link_groups
            and find_tool("sops")
            and ("SOPS_AGE_KEY" in os.environ or get_age_key_file().exists())
        ):
            _, _, _, links = decrypt_all(sec_file)
        keys = resolve_meta_keys(spec, meta, links=links, link_groups=raw_link_groups)
        if keys:
            names = " ".join(keys)
            print(f"unset {names}" + (f" && _sec_untrack {names}" if args.track else ""))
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
    _, selected = load_selected(spec)
    if args.track and selected:
        print("_sec_track", *selected)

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
    flat, selected = load_selected(spec)

    child_env = build_scoped_env(flat, selected)
    child_env["SEC_SHELL"] = spec
    shell = os.environ.get("SHELL") or "/bin/sh"
    keys_label = ", ".join(selected.keys()) if selected else "(none)"
    print(
        f"Entering subshell with: {keys_label} (type 'exit' or Ctrl-D to clear)",
        file=sys.stderr,
        flush=True,
    )
    try:
        os.execvpe(shell, [shell], child_env)
    except FileNotFoundError:
        die(f"shell not found: {shell}", code=127)
    except PermissionError:
        die(f"permission denied: {shell}", code=126)
    return 0
