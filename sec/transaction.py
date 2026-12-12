"""Serialize read-modify-write commands and commit only verified ciphertext."""

from __future__ import annotations

import fcntl
import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .common import die, get_sec_file, sops_env
from .deps import require_tool
from .expiry import parse_iso_utc
from .links import find_link_errors
from .store import decrypt_all


@contextmanager
def write_lock(*, initialize=False):
    path = get_sec_file().resolve()
    if initialize:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    elif not path.is_file():
        die(f"secrets file not found: {path}")
    # Lock a stable inode, not the file replaced by the transaction.
    lock = path.with_name(f".{path.name}.lock")
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def commit_changes(sec_file, changes=None, comments=None):
    """Called under write_lock. No changes argument means interactive edit."""
    from .batch import apply_changes

    path = sec_file.resolve()
    with tempfile.TemporaryDirectory(prefix=".sec-", dir=path.parent) as tmp:
        staged = Path(tmp) / path.name
        shutil.copyfile(path, staged)
        staged.chmod(0o600)
        if changes is None:
            rc = subprocess.call([require_tool("sops"), str(staged)], env=sops_env())
            if rc == 200:
                return
            if rc:
                die("edit failed; original store unchanged")
        else:
            apply_changes(staged, changes, comments)
        groups, flat, expires, links = decrypt_all(staged)
        errors = find_link_errors(groups, links)
        for key, expiry in expires.items():
            if key not in flat or parse_iso_utc(expiry) is None:
                errors.append(f"invalid expiration entry for {key}")
        if errors:
            die("; ".join(errors))
        staged.chmod(0o600)
        with staged.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(staged, path)
    return expires
