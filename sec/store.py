"""Encrypted YAML store access, target resolution, and core inspection commands."""

from __future__ import annotations

import os
import re
import sys

from .common import (
    AGE_PUB_RE,
    EXPIRES_SECTION,
    LINKS_SECTION,
    RESERVED_GROUPS,
    VALID_GROUP_RE,
    VALID_KEY_RE,
    die,
    get_age_key_file,
    get_sec_file,
    sops_env,
)
from .deps import confirm_install, find_tool, require_tool
from .expiry import (
    filter_expired_selected,
    format_expiry_tag,
    is_expired_iso,
    parse_duration,
    parse_iso_utc,
)
from .links import (
    expand_group_targets,
    find_link_errors,
    parse_link_value,
)


def extract_age_public_key(age_key_file) -> str:
    import subprocess

    keygen = find_tool("age-keygen")
    if keygen:
        proc = subprocess.run(
            [keygen, "-y", str(age_key_file)],
            capture_output=True,
            text=True,
        )
        pub = proc.stdout.strip()
        if proc.returncode == 0 and pub.startswith("age1"):
            return pub

    m = AGE_PUB_RE.search(age_key_file.read_text(encoding="utf-8"))
    if m:
        return m.group(1)

    die(f"could not derive age public key from {age_key_file} (try 'sec deps install age-keygen')")
    return ""


def generate_age_keypair(age_key_file) -> None:
    import pathlib
    import subprocess
    import tempfile

    age_key_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    keygen = require_tool("age-keygen")

    with tempfile.TemporaryDirectory(dir=age_key_file.parent) as tmpdir:
        os.chmod(tmpdir, 0o700)
        tmp_key = pathlib.Path(tmpdir) / "keys.txt"
        proc = subprocess.run(
            [keygen, "-o", str(tmp_key)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            err = proc.stderr.strip() or f"age-keygen exited with {proc.returncode}"
            die(f"failed to generate age keypair: {err}")
        os.chmod(tmp_key, 0o600)
        os.replace(tmp_key, age_key_file)
    os.chmod(age_key_file, 0o600)


_YAML_ENTRY_RE = re.compile(
    r"""^(?:"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|([^ :][^:]*?)):(?:[ \t]+|$)(.*)$"""
)
_YAML_QUOTED_END = {
    '"': re.compile(r'(?:[^"\\]|\\.)*"'),
    # Never backtrack into the first half of an escaped quote pair.
    "'": re.compile(r"(?:[^']|'')*'(?!')"),
}


def _parse_link_targets(value: str) -> list[str] | None:
    targets = parse_link_value(value)
    for target in targets:
        group, dot, key = target.partition(".")
        if not VALID_GROUP_RE.fullmatch(group) or (dot and not VALID_KEY_RE.fullmatch(key)):
            return None
    return targets


def _parse_yaml_metadata(text: str) -> tuple[
    dict[str, list[tuple[str, str]]],
    dict[str, str],
    dict[str, list[str]],
    dict[str, list[str]],
]:
    meta: dict[str, list[tuple[str, str]]] = {}
    expires: dict[str, str] = {}
    links: dict[str, list[str]] = {}
    section_keys: dict[str, list[str]] = {EXPIRES_SECTION: [], LINKS_SECTION: []}
    current_group: str | None = None
    entry_indent: int | None = None
    quote_end: re.Pattern[str] | None = None
    pending_comments: list[tuple[int, str]] = []

    # SOPS emits block mappings. Read only direct entries, skipping nested
    # lines (possibly block scalar content) and continuations of quoted values.
    # str.splitlines() also splits Unicode characters that can be scalar data.
    for raw_line in text.split("\n"):
        raw_line = raw_line.rstrip("\r")
        if quote_end is not None:
            if quote_end.match(raw_line):
                quote_end = None
            continue

        content = raw_line.lstrip(" ")
        indent = len(raw_line) - len(content)
        if not content.strip():
            pending_comments.clear()
            continue
        if content.startswith("#"):
            if current_group in meta and indent and (entry_indent is None or indent == entry_indent):
                comment = content[1:].strip()
                if comment and not comment.startswith("ENC["):
                    pending_comments.append((indent, comment))
            continue

        if indent == 0:
            current_group = None
            entry_indent = None
            pending_comments.clear()
        elif current_group is None:
            continue
        elif entry_indent is None:
            entry_indent = indent
        elif indent != entry_indent:
            pending_comments.clear()
            continue

        entry = _YAML_ENTRY_RE.match(content)
        if not entry:
            pending_comments.clear()
            continue
        double_name, single_name, plain_name, value = entry.groups()
        name = double_name or single_name or (plain_name or "").rstrip()
        value = value.rstrip()
        quoted = bool(value and value[0] in _YAML_QUOTED_END)
        if quoted:
            end = _YAML_QUOTED_END[value[0]]
            closing = end.match(value, 1)
            if closing is None:
                quote_end = end
                value = ""
            else:
                value = value[1 : closing.end() - 1]
        elif value.startswith("#"):
            value = ""
        else:
            value = re.split(r"[ \t]+#", value, maxsplit=1)[0]

        if indent == 0:
            if name == "sops":
                break
            if VALID_GROUP_RE.fullmatch(name) and not quoted and value in ("", "{}"):
                current_group = name
                if name not in RESERVED_GROUPS:
                    meta.setdefault(name, [])
        elif current_group == EXPIRES_SECTION:
            if VALID_KEY_RE.fullmatch(name):
                section_keys[EXPIRES_SECTION].append(name)
                if value and not value.startswith("ENC[") and parse_iso_utc(value) is not None:
                    expires[name] = value
        elif current_group == LINKS_SECTION:
            if VALID_GROUP_RE.fullmatch(name) and name not in RESERVED_GROUPS:
                section_keys[LINKS_SECTION].append(name)
                if value and not value.startswith("ENC["):
                    targets = _parse_link_targets(value)
                    if targets is not None:
                        links[name] = targets
        elif VALID_KEY_RE.fullmatch(name):
            desc = "; ".join(comment for level, comment in pending_comments if level == indent)
            meta[current_group].append((name, desc))
        pending_comments.clear()

    return meta, expires, links, section_keys


def parse_yaml_meta_and_extras_text(
    text: str,
) -> tuple[dict[str, list[tuple[str, str]]], dict[str, str], dict[str, list[str]]]:
    """Extract group metadata (excluding reserved sections), plaintext expirations, and plaintext links."""
    meta, expires, links, _ = _parse_yaml_metadata(text)
    return meta, expires, links


def read_metadata(path):
    """Read names and encrypted link group headers in one pass, without decryption."""
    if not path.exists():
        die(f"secrets file not found: {path}")
    meta, _, _, sections = _parse_yaml_metadata(path.read_text(encoding="utf-8"))
    return meta, set(sections[LINKS_SECTION])


def decrypt_all(
    sec_file: os.PathLike[str] | str,
) -> tuple[
    dict[str, dict[str, str]],
    dict[str, tuple[str, str]],
    dict[str, str],
    dict[str, list[str]],
]:
    import json
    import subprocess

    sops = require_tool("sops")
    if not os.path.exists(sec_file):
        die(f"secrets file not found: {sec_file}")

    proc = subprocess.run(
        [sops, "--decrypt", "--output-type", "json", str(sec_file)],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        die(f"failed to decrypt {sec_file}: sops exited with {proc.returncode}")

    try:
        raw_data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        die(f"invalid decrypted JSON from sops at line {exc.lineno}, column {exc.colno}")

    if not isinstance(raw_data, dict):
        die("unexpected top-level structure in secrets file (expected mapping)")

    groups: dict[str, dict[str, str]] = {}
    flat: dict[str, tuple[str, str]] = {}
    expires: dict[str, str] = {}
    links: dict[str, list[str]] = {}

    if EXPIRES_SECTION in raw_data:
        raw_exp = raw_data[EXPIRES_SECTION]
        if not isinstance(raw_exp, dict):
            die(f"reserved section '{EXPIRES_SECTION}' must map key names to timestamps")
        for ek, ev in raw_exp.items():
            if not VALID_KEY_RE.fullmatch(ek):
                die(f"invalid key name in '{EXPIRES_SECTION}'")
            if not isinstance(ev, str):
                die(f"expiration timestamp for {ek} must be a string")
            expires[ek] = ev

    if LINKS_SECTION in raw_data:
        raw_links = raw_data[LINKS_SECTION]
        if not isinstance(raw_links, dict):
            die(f"reserved section '{LINKS_SECTION}' must map group names to link targets")
        for lg, lv in raw_links.items():
            if not VALID_GROUP_RE.fullmatch(lg) or lg in RESERVED_GROUPS:
                die(f"invalid group name in '{LINKS_SECTION}'")
            if not isinstance(lv, str):
                die(f"link targets for {lg} must be a string")
            targets = _parse_link_targets(lv)
            if targets is None:
                die(f"invalid link target in group '{lg}'")
            links[lg] = targets

    for group, mapping in raw_data.items():
        if group in RESERVED_GROUPS:
            continue
        if not VALID_GROUP_RE.fullmatch(group):
            die("invalid group name in decrypted secrets file")
        if not isinstance(mapping, dict):
            die(f"group '{group}' must map to key/value pairs")
        gmap: dict[str, str] = {}
        for key, val in mapping.items():
            if not VALID_KEY_RE.fullmatch(key):
                die(f"invalid key name in group '{group}'")
            if not isinstance(val, str):
                die(f"value for {group}.{key} must be a string")
            if "\x00" in val:
                die(f"value for {group}.{key} contains a NUL byte")
            if key in flat:
                prev_group, _ = flat[key]
                die(f"duplicate key '{key}' found in groups '{prev_group}' and '{group}'")
            gmap[key] = val
            flat[key] = (group, val)
        groups[group] = gmap

    return groups, flat, expires, links


def resolve_targets(
    spec: str,
    groups: dict[str, dict[str, str]],
    flat: dict[str, tuple[str, str]],
    links: dict[str, list[str]] | None = None,
    *,
    offline_links=(),
    via=None,
) -> dict[str, str]:
    tokens = [tok.strip() for tok in spec.split(",")]
    if any(not tok for tok in tokens):
        die(f"invalid target specification: {spec!r}")

    links = links or {}
    selected = {}
    cache = {}
    paths = {} if via is not None else None

    def expand(group):
        return expand_group_targets(group, groups, links, cache=cache, paths=paths)

    for tok in tokens:
        group, dot, key = tok.partition(".")
        if tok == "all":
            selected.update((k, entry[1]) for k, entry in flat.items())
            if via is not None:
                via.update((k, [entry[0]]) for k, entry in flat.items())
        elif dot:
            if key in groups.get(group, {}):
                selected[key] = groups[group][key]
                if via is not None:
                    via[key] = [group]
            elif group in links and key in expand(group):
                selected[key] = cache[group][key]
                if via is not None:
                    via[key] = paths[group, key]
            elif group in offline_links and key in flat:
                selected[key] = flat[key][1]
            else:
                die(f"unknown secret target: {tok}")
        elif tok in groups or tok in links:
            entries = expand(tok)
            selected.update(entries)
            if via is not None:
                via.update((k, paths[tok, k]) for k in entries)
        elif tok in offline_links:
            continue
        elif tok in flat:
            selected[tok] = flat[tok][1]
            if via is not None:
                via[tok] = [flat[tok][0]]
        else:
            die(f"unknown group or key: {tok}")
    return selected


def resolve_meta_keys(spec, meta, links=None, link_groups=None):
    groups = {g: {k: k for k, _ in entries} for g, entries in meta.items()}
    flat = {k: (g, k) for g, keys in groups.items() for k in keys}
    offline = (link_groups or ()) if links is None else ()
    return list(resolve_targets(spec, groups, flat, links, offline_links=offline))


def load_selected(spec, *, strict=False):
    groups, flat, expires, links = decrypt_all(get_sec_file())
    selected = resolve_targets(spec, groups, flat, links)
    active, skipped = filter_expired_selected(selected, expires)
    if strict and (skipped or not active or not all(active.values())):
        die("strict mode requires a non-empty selection with all keys active and non-empty", code=2)
    return flat, active


def build_scoped_env(
    flat: dict[str, tuple[str, str]],
    selected: dict[str, str],
) -> dict[str, str]:
    """Remove inherited inline age credentials and managed keys before applying the selection."""
    child_env = os.environ.copy()
    child_env.pop("SOPS_AGE_KEY", None)
    for k in flat:
        child_env.pop(k, None)
    child_env.update(selected)
    return child_env


def split_run_command(remainder: list[str]) -> list[str]:
    if remainder and remainder[0] == "--":
        remainder = remainder[1:]
    if not remainder:
        die("missing command after target (expected: sec run <targets> -- <cmd...>)")
    return remainder


def cmd_init(args) -> int:
    import pathlib
    import subprocess
    import tempfile

    sec_file = get_sec_file()
    age_key_file = get_age_key_file()
    sops_cfg = sec_file.parent / ".sops.yaml"

    missing = [] if find_tool("sops") else ["sops"]
    if not find_tool("age-keygen") and (
        not age_key_file.exists() or not AGE_PUB_RE.search(age_key_file.read_text(encoding="utf-8"))
    ):
        missing.append("age-keygen")
    confirm_install(missing)
    sops = require_tool("sops")

    sec_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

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
                    sops,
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

        tmp_dest = None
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


def cmd_explain(args) -> int:
    import json
    from datetime import datetime, timezone

    groups, flat, expires, links = decrypt_all(get_sec_file())
    via = {}
    selected = resolve_targets(args.targets, groups, flat, links, via=via)
    now = datetime.now(timezone.utc)
    rows = []
    for key in selected:
        expired = key in expires and is_expired_iso(expires[key], now)
        row = {"key": key, "source": flat[key][0], "via": via[key],
               "status": "expired" if expired else "active"}
        if key in expires and parse_iso_utc(expires[key]) is not None:
            row["expires_at"] = expires[key]
        rows.append(row)
    active = sum(row["status"] == "active" for row in rows)
    skipped = len(rows) - active
    if args.json:
        print(json.dumps({"keys": rows, "active": active, "skipped": skipped}, indent=2))
    else:
        print("KEY\tSOURCE\tVIA\tSTATUS")
        for row in rows:
            print(row["key"], row["source"], " -> ".join(row["via"]), row["status"], sep="\t")
        print(f"Selected: {active} active, {skipped} skipped")
    return 0


def cmd_ls(args) -> int:
    import json
    import subprocess

    sec_file = get_sec_file()
    if not sec_file.exists():
        die(f"secrets file not found: {sec_file}")

    filtering = args.expired or args.expires_within is not None
    if filtering and args.no_decrypt:
        die("expiry filters require decryption", code=2)
    within = None
    if args.expires_within is not None:
        within = parse_duration(args.expires_within)
        if within is None:
            die("--expires-within requires a positive duration such as 7d", code=2)
    expires: dict[str, str] = {}
    links: dict[str, list[str]] = {}
    decrypted_extras = False
    if (
        not args.no_decrypt
        and (sops := find_tool("sops"))
        and (os.environ.get("SOPS_AGE_KEY") or get_age_key_file().exists())
    ):
        proc = subprocess.run(
            [sops, "--decrypt", "--output-type", "yaml", str(sec_file)],
            env=sops_env(),
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            meta, expires, links, sections = _parse_yaml_metadata(proc.stdout)
            raw_link_groups = sections[LINKS_SECTION]
            decrypted_extras = True

    if not decrypted_extras:
        if filtering:
            die("cannot decrypt expiry information")
        meta, raw_link_groups = read_metadata(sec_file)
    all_groups = list(
        dict.fromkeys([*meta.keys(), *links.keys(), *raw_link_groups])
    )

    if args.group:
        if args.group not in all_groups:
            die(f"unknown group: {args.group}")
        display_groups = [args.group]
    else:
        display_groups = all_groups

    now_utc = None
    if expires:
        from datetime import datetime, timezone

        now_utc = datetime.now(timezone.utc)

    if filtering:
        matching = set()
        for key, value in expires.items():
            dt = parse_iso_utc(value)
            if dt is not None and (dt <= now_utc if args.expired else now_utc < dt and dt - now_utc <= within):
                matching.add(key)
        if args.group:
            # A scoped listing includes keys inherited through any number of links.
            names = {g: {k: desc for k, desc in entries} for g, entries in meta.items()}
            expanded = expand_group_targets(args.group, names, links)
            meta = {args.group: list(expanded.items())}
        meta = {g: [(k, d) for k, d in meta.get(g, []) if k in matching] for g in display_groups}
        display_groups = [g for g in display_groups if meta[g]]
        links = {}

    if args.json:
        groups_payload: dict[str, list[dict[str, object]]] = {}
        links_payload: dict[str, list[str]] = {}
        for grp in display_groups:
            grp_entries: list[dict[str, object]] = []
            for k, desc in meta.get(grp, []):
                entry: dict[str, object] = {"key": k, "description": desc}
                if k in expires and now_utc is not None:
                    entry["expires_at"] = expires[k]
                    entry["expired"] = is_expired_iso(expires[k], now_utc)
                grp_entries.append(entry)
            groups_payload[grp] = grp_entries
            if grp in links:
                links_payload[grp] = links[grp]
        payload: dict[str, object] = {
            "file": str(sec_file),
            "groups": groups_payload,
            "links": links_payload,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    key_desc = {k: desc for items in meta.values() for k, desc in items}
    for idx, grp in enumerate(display_groups):
        if idx > 0:
            print()
        print(f"[{grp}]")
        items = meta.get(grp, [])
        grp_links = links.get(grp, [])
        if not items and not grp_links:
            if not decrypted_extras and grp in raw_link_groups:
                print("  (encrypted links)")
            else:
                print("  (empty)")
            continue
        rows: list[tuple[str, str, str]] = []
        for k, desc in items:
            tag = format_expiry_tag(expires[k], now_utc)[0] if (now_utc is not None and k in expires) else ""
            rows.append((k, tag, desc))
        for tok in grp_links:
            if "." in tok:
                _, t_key = tok.split(".", 1)
                tag = format_expiry_tag(expires[t_key], now_utc)[0] if (now_utc is not None and t_key in expires) else ""
                desc = key_desc.get(t_key, "")
                rows.append((f"-> {tok}", tag, desc))
            else:
                rows.append((f"-> {tok}", "(group)", ""))
        width = max(len(label) for label, _, _ in rows)
        tag_width = max((len(tag) for _, tag, _ in rows), default=0)
        for label, tag, desc in rows:
            if tag_width > 0:
                if desc:
                    print(f"  {label:<{width}}  {tag:<{tag_width}}  # {desc}")
                elif tag:
                    print(f"  {label:<{width}}  {tag}")
                else:
                    print(f"  {label}")
            elif desc:
                print(f"  {label:<{width}}  # {desc}")
            else:
                print(f"  {label}")
    return 0


def cmd_edit(_args) -> int:
    from .transaction import commit_changes

    commit_changes(get_sec_file())
    return 0


def cmd_check(_args) -> int:
    import stat

    errors: list[str] = []
    sec_file = get_sec_file()
    age_key_file = get_age_key_file()
    sops_cfg = sec_file.parent / ".sops.yaml"

    if not find_tool("sops"):
        errors.append("sops not found; run 'sec deps install sops'")

    if age_key_file.exists():
        mode = stat.S_IMODE(age_key_file.stat().st_mode)
        if mode != 0o600:
            errors.append(f"age key file permissions must be 0600, got {oct(mode)}: {age_key_file}")
    elif not os.environ.get("SOPS_AGE_KEY"):
        errors.append(f"age key file missing: {age_key_file}")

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

    meta, _, _, section_keys = _parse_yaml_metadata(sec_file.read_text(encoding="utf-8"))
    groups, flat, expires, links = decrypt_all(sec_file)

    for grp, mapping in groups.items():
        for k, v in mapping.items():
            if not v:
                errors.append(f"empty value for {grp}.{k}")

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

    raw_exp_keys = set(section_keys[EXPIRES_SECTION])
    if raw_exp_keys != set(expires.keys()):
        errors.append(
            f"plaintext expiry keys {sorted(raw_exp_keys)} != decrypted expiry keys {sorted(expires.keys())}"
        )

    raw_link_groups = set(section_keys[LINKS_SECTION])
    if raw_link_groups != set(links.keys()):
        errors.append(
            f"plaintext link groups {sorted(raw_link_groups)} != decrypted link groups {sorted(links.keys())}"
        )

    errors.extend(find_link_errors(groups, links))

    expired_count = 0
    if expires:
        from datetime import datetime, timezone

        now_utc = datetime.now(timezone.utc)
        for k, exp_iso in expires.items():
            if k not in flat:
                errors.append(f"orphaned expiration entry in {EXPIRES_SECTION}: {k}")
            elif parse_iso_utc(exp_iso) is None:
                errors.append(f"invalid expiration timestamp for {k}")
            elif is_expired_iso(exp_iso, now_utc):
                expired_count += 1

    if errors:
        for err in errors:
            print(f"sec check: ERROR: {err}", file=sys.stderr)
        return 1

    links_part = f", {len(links)} linked" if links else ""
    suffix = f" ({expired_count} expired)" if expired_count else ""
    print(f"OK: {len(groups)} groups, {len(flat)} keys{links_part}{suffix}")
    return 0
