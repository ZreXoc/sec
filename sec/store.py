"""Encrypted YAML store access, target resolution, and core inspection commands."""

from __future__ import annotations

import os
import sys

from .common import (
    AGE_PUB_RE,
    EXPIRES_LINE_RE,
    EXPIRES_SECTION,
    GROUP_RE,
    KEY_RE,
    LINKS_SECTION,
    RESERVED_GROUPS,
    SECTION_KV_RE,
    die,
    get_age_key_file,
    get_sec_file,
    parse_raw_section_keys,
    sops_env,
)
from .expiry import (
    format_expiry_tag,
    is_expired_iso,
    parse_iso_utc,
    parse_raw_expiry_keys,
)
from .links import (
    expand_group_targets,
    find_link_errors,
    parse_link_value,
)


def extract_age_public_key(age_key_file) -> str:
    import shutil
    import subprocess

    if shutil.which("age-keygen"):
        proc = subprocess.run(
            ["age-keygen", "-y", str(age_key_file)],
            capture_output=True,
            text=True,
        )
        pub = proc.stdout.strip()
        if proc.returncode == 0 and pub.startswith("age1"):
            return pub

    m = AGE_PUB_RE.search(age_key_file.read_text(encoding="utf-8"))
    if m:
        return m.group(1)

    die(f"could not derive age public key from {age_key_file} (install 'age')")
    return ""


def generate_age_keypair(age_key_file) -> None:
    import pathlib
    import shutil
    import subprocess
    import tempfile

    age_key_file.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(age_key_file.parent, 0o700)

    if not shutil.which("age-keygen"):
        die("'age-keygen' not found in PATH; install 'age' first")
        return

    with tempfile.TemporaryDirectory(dir=age_key_file.parent) as tmpdir:
        os.chmod(tmpdir, 0o700)
        tmp_key = pathlib.Path(tmpdir) / "keys.txt"
        proc = subprocess.run(
            ["age-keygen", "-o", str(tmp_key)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            err = proc.stderr.strip() or f"age-keygen exited with {proc.returncode}"
            die(f"failed to generate age keypair: {err}")
        os.chmod(tmp_key, 0o600)
        os.replace(tmp_key, age_key_file)
    os.chmod(age_key_file, 0o600)


def _unquote_yaml_scalar(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and (
        (val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")
    ):
        return val[1:-1]
    return val


def parse_yaml_meta_and_extras_text(
    text: str,
) -> tuple[dict[str, list[tuple[str, str]]], dict[str, str], dict[str, list[str]]]:
    """Extract group metadata (excluding reserved sections), plaintext expirations, and plaintext links."""
    meta: dict[str, list[tuple[str, str]]] = {}
    expires: dict[str, str] = {}
    links: dict[str, list[str]] = {}
    current_group: str | None = None
    pending_comments: list[str] = []

    for raw_line in text.splitlines():
        if raw_line.rstrip() == "sops:":
            break
        stripped = raw_line.strip()
        if not stripped:
            pending_comments.clear()
            continue
        if stripped.startswith("#"):
            comment_text = stripped.lstrip("#").strip()
            if (
                current_group is not None
                and current_group not in (EXPIRES_SECTION, LINKS_SECTION)
                and comment_text
                and not comment_text.startswith("ENC[")
            ):
                pending_comments.append(comment_text)
            continue

        # Top-level group header
        if not raw_line[0].isspace():
            m_grp = GROUP_RE.match(raw_line)
            if m_grp:
                current_group = m_grp.group(1)
                if current_group == "sops":
                    break
                if current_group not in (EXPIRES_SECTION, LINKS_SECTION):
                    meta.setdefault(current_group, [])
            else:
                current_group = None
            pending_comments.clear()
            continue

        # Indented entry inside reserved metadata sections or user group
        if current_group == EXPIRES_SECTION:
            m_exp = EXPIRES_LINE_RE.match(raw_line)
            if m_exp:
                exp_key = m_exp.group(1) or m_exp.group(2) or m_exp.group(3)
                exp_val = _unquote_yaml_scalar(m_exp.group(4))
                if exp_val and not exp_val.startswith("ENC["):
                    expires[exp_key] = exp_val
            continue

        if current_group == LINKS_SECTION:
            m_lnk = SECTION_KV_RE.match(raw_line)
            if m_lnk:
                lnk_grp = m_lnk.group(1) or m_lnk.group(2) or m_lnk.group(3)
                lnk_val = _unquote_yaml_scalar(m_lnk.group(4))
                if not lnk_val.startswith("ENC["):
                    links[lnk_grp] = parse_link_value(lnk_val)
            continue

        if current_group is not None:
            m_key = KEY_RE.match(raw_line)
            if m_key:
                key = m_key.group(1) or m_key.group(2) or m_key.group(3)
                desc = "; ".join(pending_comments)
                meta[current_group].append((key, desc))
                pending_comments.clear()

    return meta, expires, links


def parse_yaml_meta_text(text: str) -> dict[str, list[tuple[str, str]]]:
    """Extract group names, key names, and non-ENC comments from YAML text (ignores values)."""
    return parse_yaml_meta_and_extras_text(text)[0]


def parse_yaml_meta(path) -> dict[str, list[tuple[str, str]]]:
    """Read group/key names and plaintext comments from YAML without decrypting."""
    if not path.exists():
        die(f"secrets file not found: {path}")
    return parse_yaml_meta_text(path.read_text(encoding="utf-8"))


def decrypt_all(
    sec_file: os.PathLike[str] | str,
) -> tuple[
    dict[str, dict[str, str]],
    dict[str, tuple[str, str]],
    dict[str, str],
    dict[str, list[str]],
]:
    import json
    import shutil
    import subprocess

    if not shutil.which("sops"):
        die("sops binary not found in PATH")
    if not os.path.exists(sec_file):
        die(f"secrets file not found: {sec_file}")

    proc = subprocess.run(
        ["sops", "--decrypt", "--output-type", "json", str(sec_file)],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops exited with {proc.returncode}"
        die(f"failed to decrypt {sec_file}: {err}")

    try:
        raw_data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        die(f"invalid decrypted JSON from sops: {exc}")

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
            expires[str(ek)] = "" if ev is None else str(ev)

    if LINKS_SECTION in raw_data:
        raw_links = raw_data[LINKS_SECTION]
        if not isinstance(raw_links, dict):
            die(f"reserved section '{LINKS_SECTION}' must map group names to link targets")
        for lg, lv in raw_links.items():
            links[str(lg)] = parse_link_value("" if lv is None else str(lv))

    for group, mapping in raw_data.items():
        if group in RESERVED_GROUPS:
            continue
        if not isinstance(mapping, dict):
            die(f"group '{group}' must map to key/value pairs")
        gmap: dict[str, str] = {}
        for key, val in mapping.items():
            if not isinstance(val, str):
                val = str(val) if val is not None else ""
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
) -> dict[str, str]:
    tokens = [tok.strip() for tok in spec.split(",")]
    if not spec.strip() or any(not tok for tok in tokens):
        die(f"invalid target specification: {spec!r}")

    active_links = links or {}
    selected: dict[str, str] = {}
    for tok in tokens:
        if tok == "all":
            for gmap in groups.values():
                selected.update(gmap)
        elif "." in tok:
            group, key = tok.split(".", 1)
            if group in groups and key in groups[group]:
                selected[key] = groups[group][key]
            elif group in active_links:
                expanded = expand_group_targets(group, groups, active_links)
                if key not in expanded:
                    die(f"unknown secret target: {tok}")
                selected[key] = expanded[key]
            else:
                die(f"unknown secret target: {tok}")
        elif tok in groups or tok in active_links:
            selected.update(expand_group_targets(tok, groups, active_links))
        elif tok in flat:
            _, val = flat[tok]
            selected[tok] = val
        else:
            die(f"unknown group or key: {tok}")

    return selected


def resolve_meta_keys(
    spec: str,
    meta: dict[str, list[tuple[str, str]]],
    links: dict[str, list[str]] | None = None,
    link_groups: set[str] | None = None,
) -> list[str]:
    tokens = [tok.strip() for tok in spec.split(",")]
    if not spec.strip() or any(not tok for tok in tokens):
        die(f"invalid target specification: {spec!r}")

    group_keys: dict[str, list[str]] = {
        grp: [k for k, _ in items] for grp, items in meta.items()
    }
    flat_keys: set[str] = {k for keys in group_keys.values() for k in keys}
    active_links = links or {}
    raw_link_set = link_groups or set()
    meta_map = (
        {grp: {k: k for k in keys} for grp, keys in group_keys.items()}
        if active_links
        else {}
    )

    selected: list[str] = []
    for tok in tokens:
        if tok == "all":
            for keys in group_keys.values():
                selected.extend(keys)
        elif "." in tok:
            group, key = tok.split(".", 1)
            if group in group_keys and key in group_keys[group]:
                selected.append(key)
            elif group in active_links:
                expanded = expand_group_targets(group, meta_map, active_links)
                if key not in expanded:
                    die(f"unknown secret target: {tok}")
                selected.append(key)
            elif group in raw_link_set and key in flat_keys:
                selected.append(key)
            else:
                die(f"unknown secret target: {tok}")
        elif tok in group_keys or tok in active_links:
            if active_links:
                selected.extend(expand_group_targets(tok, meta_map, active_links).keys())
            else:
                selected.extend(group_keys[tok])
        elif tok in raw_link_set:
            continue
        elif tok in flat_keys:
            selected.append(tok)
        else:
            die(f"unknown group or key: {tok}")

    return list(dict.fromkeys(selected))


def build_scoped_env(
    flat: dict[str, tuple[str, str]],
    selected: dict[str, str],
) -> dict[str, str]:
    """Return an environment with all other managed secrets scrubbed and only selected keys set."""
    child_env = os.environ.copy()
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
    import shutil
    import subprocess
    import tempfile

    if not shutil.which("sops"):
        die("sops binary not found in PATH")

    sec_file = get_sec_file()
    age_key_file = get_age_key_file()
    sops_cfg = sec_file.parent / ".sops.yaml"

    sec_file.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(sec_file.parent, 0o700)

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
                    "sops",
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


def cmd_ls(args) -> int:
    import json
    import shutil
    import subprocess

    sec_file = get_sec_file()
    if not sec_file.exists():
        die(f"secrets file not found: {sec_file}")

    meta: dict[str, list[tuple[str, str]]] | None = None
    expires: dict[str, str] = {}
    links: dict[str, list[str]] = {}
    decrypted_extras = False
    if (
        not args.no_decrypt
        and shutil.which("sops")
        and ("SOPS_AGE_KEY" in os.environ or get_age_key_file().exists())
    ):
        proc = subprocess.run(
            ["sops", "--decrypt", "--output-type", "yaml", str(sec_file)],
            env=sops_env(),
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            meta, expires, links = parse_yaml_meta_and_extras_text(proc.stdout)
            decrypted_extras = True

    if meta is None:
        meta = parse_yaml_meta(sec_file)

    raw_link_groups = parse_raw_section_keys(sec_file, LINKS_SECTION)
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
    import shutil

    sec_file = get_sec_file()
    if not shutil.which("sops"):
        die("sops binary not found in PATH")
    if not sec_file.exists():
        die(f"secrets file not found: {sec_file}")
    os.execvpe("sops", ["sops", str(sec_file)], sops_env())
    return 0


def cmd_check(_args) -> int:
    import shutil
    import stat

    errors: list[str] = []
    sec_file = get_sec_file()
    age_key_file = get_age_key_file()
    sops_cfg = sec_file.parent / ".sops.yaml"

    if not shutil.which("sops"):
        errors.append("sops binary not found in PATH")

    if not age_key_file.exists():
        errors.append(f"age key file missing: {age_key_file}")
    else:
        mode = stat.S_IMODE(age_key_file.stat().st_mode)
        if mode != 0o600:
            errors.append(f"age key file permissions must be 0600, got {oct(mode)}: {age_key_file}")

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

    meta = parse_yaml_meta(sec_file)
    groups, flat, expires, links = decrypt_all(sec_file)

    for grp, mapping in groups.items():
        for k, v in mapping.items():
            if not isinstance(v, str) or not v:
                errors.append(f"empty or non-string value for {grp}.{k}")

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

    raw_exp_keys = parse_raw_expiry_keys(sec_file)
    if raw_exp_keys != set(expires.keys()):
        errors.append(
            f"plaintext expiry keys {sorted(raw_exp_keys)} != decrypted expiry keys {sorted(expires.keys())}"
        )

    raw_link_groups = parse_raw_section_keys(sec_file, LINKS_SECTION)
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
                errors.append(f"invalid expiration timestamp for {k}: {exp_iso!r}")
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
