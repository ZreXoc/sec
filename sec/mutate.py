"""Key creation, rotation, comments, deletion, and dotenv import commands."""

from __future__ import annotations

import sys

from .common import (
    EXPIRES_SECTION,
    IMPORT_LINE_RE,
    LINKS_SECTION,
    RESERVED_GROUPS,
    VALID_GROUP_RE,
    VALID_KEY_RE,
    die,
    get_sec_file,
)
from .expiry import is_expired_iso, parse_expires_spec
from .links import expand_group_targets, find_link_cycle, format_link_value, prune_dangling_links
from .store import decrypt_all, read_metadata
from .transaction import commit_changes


def _key_owners(sec_file, group):
    if not VALID_GROUP_RE.fullmatch(group):
        die(f"invalid group name: {group!r}")
    if group in RESERVED_GROUPS or group == "all":
        die(f"reserved group name: {group!r}")
    meta, _ = read_metadata(sec_file)
    return {k: g for g, entries in meta.items() for k, _ in entries}


def cmd_set(args) -> int:
    import getpass
    import shutil
    from datetime import datetime, timezone

    sec_file = get_sec_file()
    group = args.group
    key = args.key
    message = args.message
    expires_arg = args.expires

    if not VALID_KEY_RE.fullmatch(key):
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

    owners = _key_owners(sec_file, group)
    if key in owners and owners[key] != group:
        die(f"{key} already exists in group '{owners[key]}'")
    key_exists = key in owners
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

    if not val and not allow_keep:
        die("refusing to store empty value")
    if "\x00" in val:
        die("environment values cannot contain NUL bytes")
    changes = {group: {key: val}} if val else {}
    comments = {group: {key: message}} if message is not None else None
    updates = []
    if message is not None:
        updates.append("Updated comment" if message.strip() else "Cleared comment")
    if expires_arg is not None:
        changes[EXPIRES_SECTION] = {key: parsed_expiry}
        updates.append(f"Updated expiry ({parsed_expiry})" if parsed_expiry else "Cleared expiry")
    expires = commit_changes(sec_file, changes, comments)
    if key_exists and expires_arg is None and key in expires and is_expired_iso(expires[key], datetime.now(timezone.utc)):
        print(f"sec: warning: {group}.{key} is expired (pass -e <duration> to renew or -e never to clear)", file=sys.stderr)
    print(f"Saved {group}.{key} (len={len(val)})" if val else f"{'; '.join(updates)} for {group}.{key}")
    return 0


def _remove_keys(sec_file, pairs, groups, expires, links):
    changes = {}
    for group, key in pairs:
        changes.setdefault(group, {})[key] = None
        if key in expires:
            changes.setdefault(EXPIRES_SECTION, {})[key] = None
    remaining = prune_dangling_links(pairs, groups, links)
    return _commit_links(sec_file, links, remaining, changes)


def _commit_links(sec_file, before, after, changes):
    removed = []
    for group, targets in before.items():
        kept = after.get(group, [])
        if targets != kept:
            changes.setdefault(LINKS_SECTION, {})[group] = format_link_value(kept) if kept else None
            removed.append((group, [t for t in targets if t not in kept]))
    commit_changes(sec_file, changes)
    return removed


def _cmd_unset_expired(args) -> int:
    """Batch-remove expired keys, optionally scoped to one group."""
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

    removed_pairs = [(grp, k) for grp, k, _ in expired_targets]
    pruned = _remove_keys(sec_file, removed_pairs, groups, expires, links)

    print(
        f"Removed {len(removed_pairs)} expired key(s): "
        + ", ".join(f"{g}.{k}" for g, k in removed_pairs)
    )
    for src_grp, removed in pruned:
        print(f"Pruned dangling link(s) from {src_grp}: {', '.join(removed)}")
    return 0


def cmd_unset(args) -> int:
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

    pruned = _remove_keys(sec_file, [(group, key)], groups, expires, links)
    print(f"Removed {group}.{key}")
    for src_grp, removed in pruned:
        print(f"Pruned dangling link(s) from {src_grp}: {', '.join(removed)}")
    return 0


def parse_env_assignments(text: str, *, strict=False) -> list[tuple[str, str, bool]]:
    """Parse literal assignments. Never evaluate shell syntax."""
    import re

    items: list[tuple[str, str, bool]] = []
    for line, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = IMPORT_LINE_RE.match(raw_line)
        if not m:
            if strict:
                die(f"unsupported assignment at line {line}", code=2)
            continue
        key, raw_rhs = m.group(1), m.group(2).strip()
        if "\x00" in raw_rhs:
            die(f"NUL byte at line {line}", code=2)
        if strict and not re.fullmatch(r"""'[^']+'|"(?:[^"\\$`]|\\["\\])+"|[^\s'"\\$`;&|<>]+""", raw_rhs):
            die(f"unsupported or empty assignment at line {line}", code=2)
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
    import pathlib
    import shutil

    group = args.group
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

    parsed = parse_env_assignments(raw_text, strict=args.strict)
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
                if args.strict:
                    die(f"requested key not found: {req}", code=2)
                print(f"Warning: {req} not found in source file", file=sys.stderr)
            else:
                filtered[req] = parsed_map[req]
        parsed_map = filtered

    existing_map = _key_owners(sec_file, group)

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

    commit_changes(sec_file, {group: to_import})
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
        candidate = links.copy()
        remaining = [item for item in existing if item not in to_remove] if tokens else []
        if remaining:
            candidate[args.group] = remaining
        else:
            del candidate[args.group]
        pruned = _commit_links(sec_file, links, prune_dangling_links([], groups, candidate), {})
        if tokens:
            print(f"Removed link(s) from {args.group}: {', '.join(removed_order)}")
        else:
            print(f"Cleared links for {args.group}")
        for group, removed in pruned:
            if group != args.group:
                print(f"Pruned dangling link(s) from {group}: {', '.join(removed)}")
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
        commit_changes(sec_file, {LINKS_SECTION: {args.group: format_link_value(merged)}})
    print(f"Linked {args.group} -> {', '.join(merged)}")
    return 0
