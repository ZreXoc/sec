"""Opt-in installation of the two CLI tools used by sec, outside PATH."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from .common import die


def _directory():
    return Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share') / 'sec/bin'


def find_tool(name):
    return shutil.which(name) or shutil.which(name, path=str(_directory()))


def require_tool(name):
    tool = find_tool(name)
    if not tool:
        die(f"{name} not found; run 'sec deps install {name}'")
    return tool


# SHA-256 of the official GitHub release assets (before extracting age-keygen).
_DIGESTS = {
    'sops': {
        'linux-amd64': 'e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b',
        'linux-arm64': '53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77',
        'darwin-amd64': '42162d5cef10b74fcf80a045a70e658d7ce6e63d6ea1be6f347e44015714468d',
        'darwin-arm64': 'b97c0d434aab577dc40310e8d22ff9e45eef4c80638ab978daae9b4681c59286',
    },
    'age-keygen': {
        'linux-amd64': '63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd',
        'linux-arm64': '2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436',
        'darwin-amd64': '1e85787809b37cd1917f67029f47f47ee9c9940545beb1f60e08ee5feac3fade',
        'darwin-arm64': '4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876',
    },
}


def _install(name):
    import hashlib
    import platform
    import tarfile
    import tempfile
    from http.client import HTTPException
    from urllib.request import urlopen

    machine = platform.machine().lower()
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(machine, machine)
    system = platform.system().lower()
    target = f'{system}-{arch}'
    expected = _DIGESTS[name].get(target)
    if not expected:
        die(f'no bundled download for {target}; install {name} on PATH')
    if name == 'sops':
        url = f'https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.{system}.{arch}'
    else:
        url = f'https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-{target}.tar.gz'

    root = _directory()
    dest = root / name
    print(f"Downloading {name} for this user...", file=sys.stderr, flush=True)
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            asset = Path(tmp) / 'download'
            digest = hashlib.sha256()
            with urlopen(url, timeout=60) as response, asset.open('wb') as out:
                for chunk in iter(lambda: response.read(256 * 1024), b''):
                    digest.update(chunk)
                    out.write(chunk)
            if digest.hexdigest() != expected:
                die(f'{name}: SHA-256 mismatch; not installed')
            binary = asset
            if name == 'age-keygen':
                binary = Path(tmp) / name
                with tarfile.open(asset, 'r:gz') as archive:
                    member = archive.getmember('age/age-keygen')
                    if not member.isfile():
                        die('invalid age-keygen archive entry')
                    with archive.extractfile(member) as src, binary.open('wb') as out:
                        shutil.copyfileobj(src, out)
            binary.chmod(0o700)
            # Publish only a complete, verified executable. Never replace a user file.
            os.link(binary, dest)
    except (OSError, HTTPException, tarfile.TarError, KeyError) as exc:
        die(f'cannot install {name}: {exc}')
    return dest


def confirm_install(missing):
    if not missing:
        return
    names = ", ".join(missing)
    if not sys.stdin.isatty():
        command = "sec deps install" + (f" {missing[0]}" if len(missing) == 1 else "")
        die(f"missing {names}; run '{command}' first")
    print(
        f"Missing {names}. Download from GitHub Releases to {_directory()}? [y/N] ",
        end="", file=sys.stderr, flush=True,
    )
    try:
        answer = sys.stdin.readline().strip().lower()
    except KeyboardInterrupt:
        die("initialization cancelled", code=130)
    if answer not in ("y", "yes"):
        die("initialization cancelled; nothing downloaded")
    for name in missing:
        _install(name)


def cmd_deps(args):
    for name in ([args.tool] if args.tool else _DIGESTS):
        path = find_tool(name)
        if not path and args.action == 'install':
            path = _install(name)
        print(f"{name}: {path or 'not installed'}")
    return 0
