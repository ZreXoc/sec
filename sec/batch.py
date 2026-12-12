"""Batch updates for sec's two-level YAML store, via one SOPS editor session."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys


_NAME = r"[A-Za-z0-9_-]+"
_MAPPING = re.compile(rf"( *)(\"{_NAME}\"|'{_NAME}'|{_NAME}):(?: +(.*))?")
_HEADER = re.compile(r"(\{\})?(?: *(#.*))?")
_STYLED = re.compile(
    r'''("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[|>](?:[1-9][+-]?|[+-][1-9]?)?)([ \t]+#.*)?'''
)
_INLINE = re.compile(r"(?<![ \t])[ \t]+#")
_ESCAPED = re.compile(r"[\x7f-\x9f\u2028\u2029\ufeff]")
_BAD_COMMENT = re.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x9f\ufeff]")


def apply_changes(
    sec_file: os.PathLike[str] | str,
    changes: dict[str, dict[str, str | None]],
    comments: dict[str, dict[str, str]] | None = None,
) -> None:
    """Edit a staged encrypted YAML file; a None value deletes the named entry."""
    from .common import die, sops_env

    env = sops_env()
    env["SOPS_EDITOR"] = shlex.join([sys.executable, "-I", str(Path(__file__).resolve())])
    try:
        proc = subprocess.run(
            ["sops", "--input-type", "yaml", "--output-type", "yaml", os.path.abspath(sec_file)],
            input=json.dumps((changes, comments or {})).encode("ascii"),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        die("'sops' not found in PATH")
    except OSError:
        die("failed to launch sops batch editor")
    if proc.returncode not in (0, 200):  # 200: editor left the file unchanged
        die(f"failed to apply batch changes (sops exited with {proc.returncode})")


def _quote(value):
    # YAML accepts JSON's string syntax, but treats some raw Unicode as line breaks.
    return _ESCAPED.sub(lambda m: f"\\u{ord(m[0]):04x}", json.dumps(value, ensure_ascii=False))


def _comment_lines(comment, indent):
    for line in comment.splitlines():
        line = line.strip()
        if _BAD_COMMENT.search(line):
            raise ValueError("invalid comment")
        if line:
            yield f"{indent}# {line}"


def _edit_group(lines, indent, changes, comments):
    out = []
    seen = set()
    kept = False
    insert_at = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip(" ") or line.startswith(indent + "#"):
            out.append(line)
            i += 1
            continue
        entry = _MAPPING.fullmatch(line)
        if not entry or entry[1] != indent or not entry[3]:
            raise ValueError("unsupported YAML entry")
        key = entry[2].strip("\"'")
        if key in seen:
            raise ValueError("duplicate YAML key")
        seen.add(key)
        raw = entry[3]
        end = i + 1
        if raw[0] in "\"'|>":
            scalar = _STYLED.fullmatch(raw)
            if not scalar:
                raise ValueError("unsupported YAML value")
            inline = scalar[2] or ""
        else:
            # For a plain value, only a whitespace-delimited hash starts a comment.
            mark = _INLINE.search(raw)
            value = raw if mark is None else raw[:mark.start()]
            if (
                raw[0] in " \t!&*[]{}#@`%,"
                or value in ("-", "?")
                or value.startswith(("- ", "? ", "-\t", "?\t"))
                or re.search(r":(?:[ \t]|$)", value)
            ):
                raise ValueError("unsupported YAML scalar")
            inline = "" if mark is None else raw[mark.start():]
        if raw[0] in "|>":
            # Content uses another indentation level unless explicitly set;
            # a hash at that level is literal text, not a YAML comment.
            width = next((int(c) for c in scalar[1][1:] if c.isdigit()), len(indent))
            value_indent = indent + " " * width
            while end < len(lines) and (
                not lines[end].strip(" ") or lines[end].startswith(indent + " ")
            ):
                if lines[end].strip(" ") and not lines[end].startswith(value_indent):
                    raise ValueError("unsupported YAML block indentation")
                end += 1

        deleted = key in changes and changes[key] is None
        if deleted or key in comments:
            while len(out) > insert_at and out[-1].startswith(indent + "#"):
                out.pop()
        if not deleted:
            if key in comments:
                out.extend(_comment_lines(comments[key], indent))
            if key in changes:
                out.append(f"{indent}{entry[2]}: {_quote(changes[key])}{inline}")
            else:
                out.extend(lines[i:end])
            kept = True
        insert_at = len(out)
        i = end

    added = []
    for key, value in changes.items():
        if key not in seen and value is not None:
            if key in comments:
                added.extend(_comment_lines(comments[key], indent))
            added.append(f"{indent}{_quote(key)}: {_quote(value)}")
    if any(key not in seen and changes.get(key) is None for key in comments):
        raise ValueError("cannot comment on a missing key")
    out[insert_at:insert_at] = added
    return kept or bool(added), out


def _edit_yaml(text, changes, comments):
    # Only SOPS's canonical block mapping is supported. Keep original raw
    # lines for every unmodified entry instead of re-serializing the store.
    for group, keys in (*changes.items(), *comments.items()):
        if group == "sops" or not re.fullmatch(_NAME, group) or any(
            not re.fullmatch(_NAME, key) for key in keys
        ):
            raise ValueError("invalid batch entry name")

    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    end_marker = bool(lines and lines[-1] == "...")
    if end_marker:
        lines.pop()
    out = []
    groups = set()
    kept = False
    empty = False
    indent = None
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip(" ") or line.startswith("#"):
            out.append(line)
            i += 1
            continue
        if line == "{}" and not groups and not empty:
            empty = True
            i += 1
            continue
        entry = _MAPPING.fullmatch(line)
        header = _HEADER.fullmatch(entry[3] or "") if entry and not entry[1] else None
        if not header or empty:
            raise ValueError("unsupported YAML group")
        group = entry[2].strip("\"'")
        if group in groups or group == "sops":
            raise ValueError("duplicate or reserved YAML group")
        groups.add(group)
        end = i + 1
        while end < len(lines) and (not lines[end] or lines[end].startswith(" ")):
            end += 1
        body = lines[i + 1:end]
        first = next((ln for ln in body if ln.strip(" ")), "")
        if first and not header[1]:
            width = len(first) - len(first.lstrip(" "))
            if indent is not None and len(indent) != width:
                raise ValueError("inconsistent YAML indentation")
            indent = " " * width
        elif first or not header[1]:
            raise ValueError("unsupported YAML group body")
        has_entries, body = _edit_group(body, indent or "    ", changes.get(group, {}), comments.get(group, {}))
        if has_entries:
            out.append(line if not header[1] else f"{entry[2]}:{' ' + header[2] if header[2] else ''}")
            kept = True
        out.extend(body if has_entries else (ln.lstrip(" ") for ln in body))
        i = end

    for group in dict.fromkeys((*changes, *comments)):
        if group not in groups:
            has_entries, body = _edit_group((), indent or "    ", changes.get(group, {}), comments.get(group, {}))
            if has_entries:
                out.append(f"{_quote(group)}:")
                out.extend(body)
                kept = True
    if not kept:
        out.append("{}")  # SOPS requires one YAML document, even for an empty store.
    if end_marker:
        out.append("...")
    return "\n".join(out) + "\n"


def _main():
    try:
        changes, comments = json.load(sys.stdin.buffer)
        path = Path(sys.argv[1])
        original = path.read_bytes().decode("utf-8")
        updated = _edit_yaml(original, changes, comments)
        if updated != original:
            path.write_bytes(updated.encode("utf-8"))
    except (OSError, ValueError):
        print("sec: cannot edit staged YAML", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main())
