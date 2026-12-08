"""Key creation, rotation, comments, deletion, and dotenv import commands."""

from __future__ import annotations

import os
import sys

from .common import (
    EXPIRES_SECTION,
    GROUP_RE,
    IMPORT_LINE_RE,
    KEY_RE,
    RESERVED_GROUPS,
    VALID_GROUP_RE,
    VALID_KEY_RE,
    die,
    get_sec_file,
    sops_env,
)
from .expiry import (
    clear_key_expiry,
    is_expired_iso,
    parse_expires_spec,
    set_key_expiry,
    warn_if_rotated_key_expired,
)
from .links import (
    clear_group_links,
    expand_group_targets,
    find_link_cycle,
    prune_dangling_links,
    set_group_links,
)
from .store import decrypt_all, parse_yaml_meta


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

    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    editor_cmd = f"{shlex.quote(sys.executable)} -m sec _edit-comment"
    env = sops_env()
    prev_pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = (
        f"{pkg_parent}{os.pathsep}{prev_pythonpath}" if prev_pythonpath else pkg_parent
    )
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


def cmd_set(args) -> int:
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


def _sops_unset(
    sec_file: os.PathLike[str] | str,
    index_expr: str,
    label: str,
) -> None:
    """Remove an encrypted entry or section from `sec_file` via `sops unset`."""
    import subprocess

    proc = subprocess.run(
        ["sops", "unset", str(sec_file), index_expr],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops unset exited with {proc.returncode}"
        die(f"failed to remove {label}: {err}")


def _cmd_unset_expired(args) -> int:
    """Batch-remove expired keys, optionally scoped to one group."""
    import json
    from datetime import datetime, timezone

    if args.key is not None:
        die("cannot specify KEY with --expired (expected: sec unset --expired [group])", code=2)

    scope_group = args.group
    if scope_group is not None:
        if not VALID_GROUP_RE.match(scope_group):
            die(f"invalid group name: {scope_group!r}")
        if scope_group in RESERVED_GROUPS:
            die(f"reserved group name: {scope_group!r}")

    sec_file = get_sec_file()
    groups, _, expires, links = decrypt_all(sec_file)

    if scope_group is not None and scope_group not in groups and scope_group not in links:
        die(f"unknown group: {scope_group}")

    now_utc = datetime.now(timezone.utc)
    target_groups = [scope_group] if scope_group is not None else list(groups.keys())
    expired_targets: list[tuple[str, str, str]] = []
    for grp in target_groups:
        for k in groups.get(grp, ()):
            if k in expires and is_expired_iso(expires[k], now_utc):
                expired_targets.append((grp, k, expires[k]))

    if not expired_targets:
        if scope_group is not None:
            print(f"No expired keys found in group '{scope_group}'.")
        else:
            print("No expired keys found.")
        return 0

    if args.dry_run:
        print(f"Would remove {len(expired_targets)} expired key(s):")
        for grp, k, exp_iso in expired_targets:
            print(f"  {grp}.{k}  (expired: {exp_iso})")
        return 0

    if not args.yes:
        if not sys.stdin.isatty():
            die(
                "refusing to remove expired keys without -y/--yes in non-interactive mode (use --dry-run to preview)",
                code=2,
            )
        print(f"Expired keys to remove ({len(expired_targets)}):")
        for grp, k, exp_iso in expired_targets:
            print(f"  {grp}.{k}  (expired: {exp_iso})")
        try:
            answer = input(f"Remove {len(expired_targets)} expired key(s)? [y/N]: ")
        except (EOFError, KeyboardInterrupt):
            print("\nAborted.")
            return 1
        if answer.strip().lower() not in ("y", "yes"):
            print("Aborted.")
            return 1

    by_group: dict[str, list[str]] = {}
    for grp, k, _ in expired_targets:
        by_group.setdefault(grp, []).append(k)

    for grp, grp_keys in by_group.items():
        if len(grp_keys) == len(groups[grp]):
            _sops_unset(sec_file, f"[{json.dumps(grp)}]", grp)
        else:
            for k in grp_keys:
                _sops_unset(sec_file, f"[{json.dumps(grp)}][{json.dumps(k)}]", f"{grp}.{k}")

    removed_key_names = {k for _, k, _ in expired_targets}
    if expires and set(expires.keys()).issubset(removed_key_names):
        _sops_unset(sec_file, f"[{json.dumps(EXPIRES_SECTION)}]", EXPIRES_SECTION)
    else:
        for _, k, _ in expired_targets:
            clear_key_expiry(sec_file, k)

    removed_pairs = [(grp, k) for grp, k, _ in expired_targets]
    pruned = prune_dangling_links(sec_file, removed_pairs, groups, links)

    print(
        f"Removed {len(removed_pairs)} expired key(s): "
        + ", ".join(f"{g}.{k}" for g, k in removed_pairs)
    )
    for src_grp, removed in pruned:
        print(f"Pruned dangling link(s) from {src_grp}: {', '.join(removed)}")
    return 0


def cmd_unset(args) -> int:
    import json

    if args.expired:
        return _cmd_unset_expired(args)
    if args.dry_run or args.yes:
        die("--dry-run and -y/--yes require --expired", code=2)

    if args.group and args.key is None and "." in args.group:
        group, key = args.group.split(".", 1)
    elif args.group and args.key is not None:
        group = args.group
        key = args.key
    else:
        die("usage: sec unset <group> <KEY> (or sec unset --expired [group])", code=2)

    sec_file = get_sec_file()
    if not VALID_GROUP_RE.match(group):
        die(f"invalid group name: {group!r}")
    if not VALID_KEY_RE.match(key):
        die(f"invalid key name: {key!r}")

    groups, _, expires, links = decrypt_all(sec_file)
    if group not in groups or key not in groups[group]:
        die(f"unknown key: {group}.{key}")

    if len(groups[group]) == 1:
        index_expr = f"[{json.dumps(group)}]"
    else:
        index_expr = f"[{json.dumps(group)}][{json.dumps(key)}]"

    _sops_unset(sec_file, index_expr, f"{group}.{key}")

    if key in expires:
        clear_key_expiry(sec_file, key)

    print(f"Removed {group}.{key}")
    pruned = prune_dangling_links(sec_file, [(group, key)], groups, links)
    for src_grp, removed in pruned:
        print(f"Pruned dangling link(s) from {src_grp}: {', '.join(removed)}")
    return 0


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


def cmd_import(args) -> int:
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


def cmd_link(args) -> int:
    """List, create, or remove group/key link references in `_sec_links`."""
    if args.remove and not args.group:
        die("missing group name (expected: sec link -d <group> [<target>...])", code=2)

    if args.group is not None:
        if not VALID_GROUP_RE.match(args.group):
            die(f"invalid group name: {args.group!r}")
        if args.group in RESERVED_GROUPS or args.group == "all":
            die(f"reserved group name: {args.group!r}")

    sec_file = get_sec_file()
    groups, flat, _, links = decrypt_all(sec_file)

    if not args.remove and args.group is None:
        if not links:
            print("(no links configured)")
            return 0
        for grp, targets in links.items():
            print(f"{grp} -> {', '.join(targets)}")
        return 0

    assert args.group is not None
    if not args.remove and not args.targets:
        if args.group not in groups and args.group not in links:
            die(f"unknown group: {args.group}")
        targets = links.get(args.group, [])
        if not targets:
            print(f"(no links for {args.group})")
            return 0
        print(f"{args.group} -> {', '.join(targets)}")
        return 0

    if args.remove:
        existing = links.get(args.group, [])
        if not existing:
            die(f"no links for group: {args.group}")
        if not args.targets:
            clear_group_links(sec_file, args.group)
            print(f"Cleared links for {args.group}")
            return 0
        tokens = [tok.strip() for arg in args.targets for tok in arg.split(",")]
        if any(not tok for tok in tokens):
            die("invalid empty link target")
        to_remove: set[str] = set()
        removed_order: list[str] = []
        for tok in tokens:
            if tok in existing:
                matches = [tok]
            elif "." not in tok:
                matches = [item for item in existing if item.endswith(f".{tok}")]
            else:
                matches = []
            if not matches:
                die(f"link target not found on {args.group}: {tok}")
            for item in matches:
                if item not in to_remove:
                    to_remove.add(item)
                    removed_order.append(item)
        remaining = [item for item in existing if item not in to_remove]
        if remaining:
            set_group_links(sec_file, args.group, remaining)
        else:
            clear_group_links(sec_file, args.group)
        print(f"Removed link(s) from {args.group}: {', '.join(removed_order)}")
        return 0

    tokens = [tok.strip() for arg in args.targets for tok in arg.split(",")]
    if not tokens or any(not tok for tok in tokens):
        die("invalid empty link target")

    canonical: list[str] = []
    for tok in tokens:
        if tok == "all":
            die("cannot link 'all'; link specific groups or keys instead")
        if "." in tok:
            src_grp, src_key = tok.split(".", 1)
            if src_grp not in groups and src_grp not in links:
                die(f"unknown link target: {tok}")
            resolved = expand_group_targets(src_grp, groups, links)
            if src_key not in resolved:
                die(f"unknown link target: {tok}")
            canonical.append(f"{src_grp}.{src_key}")
        elif tok in groups or tok in links:
            canonical.append(tok)
        elif tok in flat:
            src_grp, _ = flat[tok]
            canonical.append(f"{src_grp}.{tok}")
        else:
            die(f"unknown link target: {tok}")

    existing = links.get(args.group, [])
    merged = list(dict.fromkeys([*existing, *canonical]))
    candidate_links = {**links, args.group: merged}
    cycle = find_link_cycle(candidate_links)
    if cycle is not None:
        die(f"cyclic group link detected: {' -> '.join(cycle)}")

    if merged != existing:
        set_group_links(sec_file, args.group, merged)
    print(f"Linked {args.group} -> {', '.join(merged)}")
    return 0
