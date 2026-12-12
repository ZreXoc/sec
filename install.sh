#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
fi
IS_LOCAL=0
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/bin/sec" ] && [ -f "$SCRIPT_DIR/sec/cli.py" ]; then
  IS_LOCAL=1
fi

BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/sec"
SKILL_DIR="$HOME/.agents/skills/sec"
MODE=""
INSTALL_SKILL=1
UNINSTALL=0
REF="${SEC_REF:-main}"
REF_EXPLICIT=0
REPO="${SEC_REPO:-ZreXoc/sec}"
TMP_DIR=""

cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf -- "$TMP_DIR"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage:
  ./install.sh [options]
  curl -fsSL https://raw.githubusercontent.com/ZreXoc/sec/main/install.sh | bash -s -- [options]

Options:
  --symlink          Symlink bin/sec and skills/sec from local checkout (default locally)
  --copy             Copy files to ~/.local/bin and ~/.local/share/sec (default remotely)
  --bin-dir DIR      Target bin directory (default: ${XDG_BIN_HOME:-~/.local/bin})
  --skill-dir DIR    Target skill directory (default: ~/.agents/skills/sec)
  --ref REF          Git ref/tag/branch to download in remote mode (default: main)
  --repo OWNER/REPO  GitHub repository in remote mode (default: ZreXoc/sec)
  --no-skill         Skip installing the Agent skill
  --uninstall        Remove installer-managed files and links; leave other files untouched
  -h, --help         Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --symlink)
      MODE="symlink"
      shift
      ;;
    --copy)
      MODE="copy"
      shift
      ;;
    --bin-dir)
      [ $# -ge 2 ] && [ -n "$2" ] || { echo "install.sh: --bin-dir requires an argument" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --skill-dir)
      [ $# -ge 2 ] && [ -n "$2" ] || { echo "install.sh: --skill-dir requires an argument" >&2; exit 2; }
      SKILL_DIR="$2"
      shift 2
      ;;
    --ref)
      [ $# -ge 2 ] || { echo "install.sh: --ref requires an argument" >&2; exit 2; }
      REF="$2"
      REF_EXPLICIT=1
      shift 2
      ;;
    --repo)
      [ $# -ge 2 ] || { echo "install.sh: --repo requires an argument" >&2; exit 2; }
      REPO="$2"
      shift 2
      ;;
    --no-skill)
      INSTALL_SKILL=0
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "install.sh: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

command -v python3 >/dev/null 2>&1 || { echo "install.sh: Python 3.8+ is required" >&2; exit 1; }

manage_install() {
  python3 - "$BIN_DIR/sec" "$DATA_DIR" "$SKILL_DIR" "$INSTALL_SKILL" "$@" <<'PY'
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile


def destination(value):
    path = Path(os.path.abspath(value))
    return path.parent.resolve() / path.name


def inside(path, root):
    return path == root or root in path.parents


def overlaps(left, right):
    return inside(left, right) or inside(right, left)


def attributes(path):
    try:
        return path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None


def kind(info):
    if info is None:
        return None
    return stat.S_IFMT(info.st_mode)


def identity(path, expected=None):
    # Never follow a replacement symlink, including one in an ancestor.
    try:
        if path.parent.resolve() != path.parent:
            return None
    except RuntimeError:  # Symlink loop on Python < 3.13.
        return None
    info = attributes(path)
    if info is None:
        return None
    result = [kind(info), info.st_dev, info.st_ino]
    if expected is not None and result != expected[:3]:
        return None
    if stat.S_ISREG(info.st_mode):
        with path.open("rb") as stream:
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
        result += [stat.S_IMODE(info.st_mode), digest.hexdigest()]
    elif stat.S_ISLNK(info.st_mode):
        result.append(os.readlink(path))
    return result


def descendants(root, skip_bytecode=False):
    for child in root.iterdir():
        entry_kind = kind(child.lstat())
        if skip_bytecode and entry_kind == stat.S_IFDIR and child.name == "__pycache__":
            continue
        yield child, entry_kind
        if entry_kind == stat.S_IFDIR:
            yield from descendants(child, skip_bytecode)


def conflict(path):
    raise ValueError(f"refusing to overwrite unmanaged path: {path}")


def remove_empty(path):
    try:
        path.rmdir()
    except OSError as exc:
        if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
            raise
        return False
    return True


def copy_file(source, path, launcher):
    with source.open("rb") as src:
        dst = path.open("xb")
        try:
            with dst:
                if launcher:
                    # Prevent Python from writing bytecode into the installed tree.
                    dst.write(src.read().replace(b"python3 -c ", b"python3 -B -c "))
                else:
                    shutil.copyfileobj(src, dst)
            path.chmod(0o755 if launcher else stat.S_IMODE(source.stat().st_mode) & 0o777)
        except (OSError, KeyboardInterrupt):
            path.unlink()
            raise


def manage():
    bin_path, data, skill_path = map(destination, sys.argv[1:4])
    with_skill = sys.argv[4] == "1"
    mode = sys.argv[5]
    uninstall = mode == "uninstall"
    package = data / "sec"
    manifest = data / ".sec-install.json"
    if kind(attributes(data)) not in (None, stat.S_IFDIR):
        conflict(data)

    state = {"format": 1, "bin": str(bin_path), "skill": None, "data": None, "entries": {}}
    manifest_kind = kind(attributes(manifest))
    if manifest_kind is not None:
        if manifest_kind != stat.S_IFREG:
            conflict(manifest)
        try:
            with manifest.open(encoding="utf-8") as stream:
                saved = json.load(stream)
        except ValueError:
            conflict(manifest)
        if not isinstance(saved, dict) or saved.keys() != state.keys() or saved["format"] != 1:
            conflict(manifest)
        state = saved
    elif uninstall:
        print("No managed sec installation found.")
        return

    saved_bin = Path(state["bin"])
    saved_skill = Path(state["skill"]) if state["skill"] is not None else None
    if saved_bin != bin_path:
        if uninstall:
            print(f"No managed sec installation at {bin_path}.")
            return
        raise ValueError(f"sec is already managed at {saved_bin}; uninstall it first")
    if with_skill and saved_skill is not None and saved_skill != skill_path and not uninstall:
        raise ValueError(f"skill is already managed at {saved_skill}; uninstall it first")
    selected_skill = with_skill and saved_skill in (None, skill_path)

    if overlaps(bin_path, package) or overlaps(bin_path, manifest):
        raise ValueError("binary destination overlaps installer data")
    if selected_skill and any(overlaps(skill_path, path) for path in (package, manifest, bin_path)):
        raise ValueError("skill destination overlaps the binary or installer data")

    recorded = {Path(path): entry for path, entry in state["entries"].items()}
    for path, entry in recorded.items():
        if (
            not isinstance(entry, list) or len(entry) < 3
            or not path.is_absolute() or ".." in path.parts
            or not (path == saved_bin or inside(path, package) or saved_skill is not None and inside(path, saved_skill))
        ):
            raise ValueError(f"invalid path in install manifest: {path}")
    selected = {
        path for path in recorded
        if path == bin_path or inside(path, package) or selected_skill and inside(path, skill_path)
    }
    owned = {path for path in selected if identity(path, recorded[path]) == recorded[path]}

    wanted = {}
    if not uninstall:
        repo = Path(sys.argv[6]).resolve()
        sources = (repo / "bin/sec", repo / "sec", repo / "skills/sec")
        targets = [bin_path]
        if mode == "copy":
            targets.append(package)
        if selected_skill:
            targets.append(skill_path)
        for target in targets:
            if any(overlaps(target, source) for source in sources):
                raise ValueError(f"destination overlaps the source checkout: {target}")
        wanted[bin_path] = (stat.S_IFLNK if mode == "symlink" else stat.S_IFREG, sources[0])
        trees = [(package, sources[1])] if mode == "copy" else []
        if selected_skill:
            trees.append((skill_path, sources[2]))
        for root, source in trees:
            if mode == "symlink":
                wanted[root] = (stat.S_IFLNK, source)
                continue
            if kind(attributes(source)) != stat.S_IFDIR:
                raise ValueError(f"missing source directory: {source}")
            wanted[root] = (stat.S_IFDIR, source)
            for child, entry_kind in descendants(source, skip_bytecode=True):
                if entry_kind not in (stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK):
                    raise ValueError(f"unsupported source path: {child}")
                wanted[root / child.relative_to(source)] = (entry_kind, child)
        if selected_skill:
            state["skill"] = str(skill_path)

    # Preflight every destination before changing any managed files.
    fresh = set()
    for path, (entry_kind, _) in wanted.items():
        current = None if path.parent in fresh else kind(attributes(path))
        if current == stat.S_IFDIR == entry_kind:
            continue
        if current is not None and (
            path not in owned or current == stat.S_IFDIR and any(
                child not in owned for child, _ in descendants(path)
            )
        ):
            conflict(path)
        if entry_kind == stat.S_IFDIR:
            fresh.add(path)

    entries = {str(path): recorded[path] for path in recorded if path not in selected or path in owned}
    if not uninstall and attributes(data) is None:
        data.mkdir(parents=True)
        state["data"] = identity(data)

    try:
        # Descendants first; rmdir never removes files added by the user.
        for path in sorted(owned, key=lambda path: len(path.parts), reverse=True):
            entry_kind = recorded[path][0]
            if entry_kind == stat.S_IFDIR and wanted.get(path, (None,))[0] == stat.S_IFDIR:
                continue
            if entry_kind == stat.S_IFDIR:
                if not remove_empty(path) and not uninstall:
                    continue
            else:
                path.unlink()
            entries.pop(str(path))

        for path, (entry_kind, source) in wanted.items():
            if entry_kind == stat.S_IFDIR:
                if attributes(path) is not None:
                    continue
                path.mkdir(parents=path == package or path == skill_path)
            else:
                if path == bin_path or path == skill_path:
                    path.parent.mkdir(parents=True, exist_ok=True)
                if entry_kind == stat.S_IFLNK:
                    target = os.readlink(source) if path not in (bin_path, skill_path) else source
                    path.symlink_to(target)
                else:
                    copy_file(source, path, launcher=path == bin_path)
            entries[str(path)] = identity(path)
    finally:
        state["entries"] = entries
        if uninstall and not entries:
            manifest.unlink()
            if state["data"] is not None and identity(data, state["data"]) == state["data"]:
                remove_empty(data)
        else:
            if uninstall and selected_skill:
                state["skill"] = None
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=data, delete=False) as stream:
                tmp = Path(stream.name)
                try:
                    json.dump(state, stream)
                    stream.close()
                    tmp.replace(manifest)
                finally:
                    if tmp.exists():
                        tmp.unlink()

    if uninstall:
        print("Removed managed sec installation files.")
        return
    details = f"-> {sources[0]}" if mode == "symlink" else f"(package: {package})"
    print(f"Installed binary ({mode}): {bin_path} {details}")
    if selected_skill:
        suffix = f" -> {repo / 'skills/sec'}" if mode == "symlink" else ""
        print(f"Installed skill ({mode}): {skill_path}{suffix}")


if sys.version_info < (3, 8):
    sys.exit("install.sh: Python 3.8+ is required")

try:
    manage()
except (OSError, ValueError, TypeError, AttributeError, RuntimeError) as exc:
    sys.exit(f"install.sh: {exc}")
PY
}

if [ "$UNINSTALL" -eq 1 ]; then
  manage_install uninstall
  exit 0
fi

USE_REMOTE=0
if [ "$IS_LOCAL" -eq 0 ] || [ "$REF_EXPLICIT" -eq 1 ] || [ -n "${SEC_TARBALL_URL:-}" ]; then
  USE_REMOTE=1
fi

if [ "$USE_REMOTE" -eq 1 ]; then
  if [ "$MODE" = "symlink" ]; then
    echo "install.sh: --symlink requires a local git checkout; use --copy or omit --symlink for remote install" >&2
    exit 2
  fi
  MODE="copy"
  command -v tar >/dev/null 2>&1 || { echo "install.sh: 'tar' is required for remote install" >&2; exit 1; }
  TMP_DIR="$(mktemp -d)"
  TARBALL_URL="${SEC_TARBALL_URL:-https://github.com/${REPO}/archive/${REF}.tar.gz}"
  echo "Fetching sec (${REF})..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$TARBALL_URL" -o "$TMP_DIR/sec.tar.gz"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TMP_DIR/sec.tar.gz" "$TARBALL_URL"
  else
    echo "install.sh: curl or wget is required for remote install" >&2
    exit 1
  fi
  mkdir -p "$TMP_DIR/src"
  tar -xzf "$TMP_DIR/sec.tar.gz" -C "$TMP_DIR/src" --strip-components=1
  if [ ! -f "$TMP_DIR/src/bin/sec" ] || [ ! -f "$TMP_DIR/src/sec/cli.py" ]; then
    echo "install.sh: downloaded archive does not look like a sec repository" >&2
    exit 1
  fi
  REPO_DIR="$TMP_DIR/src"
else
  REPO_DIR="$SCRIPT_DIR"
  [ -n "$MODE" ] || MODE="symlink"
fi

manage_install "$MODE" "$REPO_DIR"

_install_hint() {
  case "$(uname -s 2>/dev/null || echo Unknown)" in
    Darwin) echo "brew install sops age" ;;
    *) echo "install 'sops' and 'age' via your package manager (e.g. pacman -S sops age)" ;;
  esac
}

if ! command -v sops >/dev/null 2>&1; then
  echo "Warning: 'sops' is not in PATH. Run: $(_install_hint)" >&2
elif ! command -v age-keygen >/dev/null 2>&1; then
  echo "Warning: 'age-keygen' is not in PATH. Install 'age' to generate new keypairs with 'sec init'." >&2
fi

case ":${PATH:-}:" in
  *":$BIN_DIR:"*) ;;
  *) echo "Note: add $BIN_DIR to your PATH to invoke 'sec' directly." ;;
esac
