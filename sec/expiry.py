"""Expiration parsing, formatting, filtering, and metadata persistence."""

from __future__ import annotations

import os
import re
import sys

from .common import (
    DURATION_TOKEN_RE,
    EXPIRES_SECTION,
    GROUP_RE,
    KEY_RE,
    die,
    sops_env,
)


def parse_iso_utc(raw: str):
    from datetime import datetime, timezone

    s = raw.strip()
    if not s:
        return None
    if s[-1] in ("Z", "z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.now().astimezone().tzinfo)
    return dt.astimezone(timezone.utc)


def parse_expires_spec(raw: str) -> str | None:
    from datetime import datetime, timedelta, timezone

    s = raw.strip()
    if not s or s.lower() in ("none", "never"):
        return None

    pos = 0
    total_secs = 0
    matched_any = False
    for m in DURATION_TOKEN_RE.finditer(s):
        if s[pos : m.start()].strip():
            matched_any = False
            break
        matched_any = True
        num = int(m.group(1))
        unit = m.group(2).lower()
        if unit.startswith("w"):
            total_secs += num * 604800
        elif unit.startswith("d"):
            total_secs += num * 86400
        elif unit.startswith("h"):
            total_secs += num * 3600
        elif unit.startswith("m"):
            total_secs += num * 60
        else:
            total_secs += num
        pos = m.end()

    if matched_any and not s[pos:].strip():
        if total_secs <= 0:
            die(f"expiration duration must be greater than zero: {raw!r}", code=2)
        dt_utc = datetime.now(timezone.utc) + timedelta(seconds=total_secs)
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        try:
            dt_day = datetime.strptime(s, "%Y-%m-%d").replace(hour=23, minute=59, second=59)
        except ValueError:
            die(f"invalid expiration date: {raw!r}", code=2)
        local_tz = datetime.now().astimezone().tzinfo
        return dt_day.replace(tzinfo=local_tz).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    dt_parsed = parse_iso_utc(s)
    if dt_parsed is None:
        die(
            f"invalid expiration specification: {raw!r} "
            "(expected duration like 12h/11h59min/7d, date YYYY-MM-DD, ISO timestamp, or 'never')",
            code=2,
        )
    return dt_parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def format_expiry_tag(exp_iso: str, now_utc) -> tuple[str, bool]:
    dt = parse_iso_utc(exp_iso)
    if dt is None:
        return "(invalid-expiry)", True
    rem = int((dt - now_utc).total_seconds())
    if rem <= 0:
        return "(expired)", True
    if rem < 60:
        return f"({rem}s)", False
    if rem < 3600:
        return f"({rem // 60}min)", False
    if rem < 86400:
        hours, mins = rem // 3600, (rem % 3600) // 60
        return (f"({hours}h{mins}min)" if mins > 0 else f"({hours}h)"), False
    days, hours = rem // 86400, (rem % 86400) // 3600
    return (f"({days}d{hours}h)" if hours > 0 else f"({days}d)"), False


def is_expired_iso(exp_iso: str, now_utc) -> bool:
    dt = parse_iso_utc(exp_iso)
    return dt is None or dt <= now_utc


def filter_expired_selected(
    selected: dict[str, str],
    expires: dict[str, str],
) -> tuple[dict[str, str], list[str]]:
    if not expires or not selected or not any(k in expires for k in selected):
        return selected, []

    from datetime import datetime, timezone

    now_utc = datetime.now(timezone.utc)
    active: dict[str, str] = {}
    skipped: list[str] = []
    for k, v in selected.items():
        if k in expires and is_expired_iso(expires[k], now_utc):
            skipped.append(k)
        else:
            active[k] = v
    if skipped:
        print(
            f"sec: warning: skipping expired key(s): {', '.join(skipped)}",
            file=sys.stderr,
        )
    return active, skipped


def parse_raw_expiry_keys(sec_file: os.PathLike[str] | str) -> set[str]:
    """Return key names currently listed under `_sec_expires` without decrypting values."""
    keys: set[str] = set()
    in_expires = False
    with open(sec_file, "r", encoding="utf-8") as handle:
        content = handle.read()
    for raw_line in content.splitlines():
        if raw_line.rstrip() == "sops:":
            break
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line[0].isspace():
            m_grp = GROUP_RE.match(raw_line)
            in_expires = bool(m_grp and m_grp.group(1) == EXPIRES_SECTION)
            continue
        if in_expires:
            m_key = KEY_RE.match(raw_line)
            if m_key:
                key = m_key.group(1) or m_key.group(2) or m_key.group(3)
                keys.add(key)
    return keys


def set_key_expiry(sec_file: os.PathLike[str] | str, key: str, iso_utc: str) -> None:
    import json
    import subprocess

    expiry_keys = parse_raw_expiry_keys(sec_file)
    if expiry_keys:
        index_expr = f"[{json.dumps(EXPIRES_SECTION)}][{json.dumps(key)}]"
        stdin_payload = json.dumps(iso_utc)
    else:
        index_expr = f"[{json.dumps(EXPIRES_SECTION)}]"
        stdin_payload = json.dumps({key: iso_utc})

    proc = subprocess.run(
        ["sops", "set", "--value-stdin", str(sec_file), index_expr],
        input=stdin_payload,
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops set exited with {proc.returncode}"
        die(f"failed to set expiration for {key}: {err}")


def clear_key_expiry(sec_file: os.PathLike[str] | str, key: str) -> bool:
    import json
    import subprocess

    expiry_keys = parse_raw_expiry_keys(sec_file)
    if key not in expiry_keys:
        return False

    if len(expiry_keys) == 1:
        index_expr = f"[{json.dumps(EXPIRES_SECTION)}]"
    else:
        index_expr = f"[{json.dumps(EXPIRES_SECTION)}][{json.dumps(key)}]"

    proc = subprocess.run(
        ["sops", "unset", str(sec_file), index_expr],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"sops unset exited with {proc.returncode}"
        die(f"failed to clear expiration for {key}: {err}")
    return True


def warn_if_rotated_key_expired(
    sec_file: os.PathLike[str] | str,
    group: str,
    key: str,
) -> None:
    import json
    import subprocess

    if key not in parse_raw_expiry_keys(sec_file):
        return
    extract_expr = f"[{json.dumps(EXPIRES_SECTION)}][{json.dumps(key)}]"
    proc = subprocess.run(
        ["sops", "--decrypt", "--extract", extract_expr, str(sec_file)],
        env=sops_env(),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return
    from datetime import datetime, timezone

    if is_expired_iso(proc.stdout.strip(), datetime.now(timezone.utc)):
        print(
            f"sec: warning: {group}.{key} is expired (pass -e <duration> to renew or -e never to clear)",
            file=sys.stderr,
        )
