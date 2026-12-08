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
  --uninstall        Remove installed sec binary, data directory, and skill links/copies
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
      [ $# -ge 2 ] || { echo "install.sh: --bin-dir requires an argument" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --skill-dir)
      [ $# -ge 2 ] || { echo "install.sh: --skill-dir requires an argument" >&2; exit 2; }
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

TARGET_BIN="$BIN_DIR/sec"

if [ "$UNINSTALL" -eq 1 ]; then
  WAS_SYMLINK=0
  [ -L "$TARGET_BIN" ] && WAS_SYMLINK=1
  if [ -L "$TARGET_BIN" ] || [ -f "$TARGET_BIN" ]; then
    rm -f "$TARGET_BIN"
    echo "Removed $TARGET_BIN"
  fi
  if [ "$WAS_SYMLINK" -eq 0 ] && [ -d "$DATA_DIR/sec" ]; then
    rm -rf "$DATA_DIR/sec"
    rmdir "$DATA_DIR" 2>/dev/null || true
    echo "Removed $DATA_DIR/sec"
  fi
  if [ "$INSTALL_SKILL" -eq 1 ]; then
    if [ -L "$SKILL_DIR" ]; then
      rm -f "$SKILL_DIR"
      echo "Removed $SKILL_DIR"
    elif [ -d "$SKILL_DIR" ]; then
      rm -rf "$SKILL_DIR"
      echo "Removed $SKILL_DIR"
    fi
  fi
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

mkdir -p "$BIN_DIR"
if [ -L "$TARGET_BIN" ] || [ -f "$TARGET_BIN" ]; then
  rm -f "$TARGET_BIN"
elif [ -d "$TARGET_BIN" ]; then
  echo "install.sh: refusing to overwrite directory at $TARGET_BIN" >&2
  exit 1
fi

if [ "$MODE" = "symlink" ]; then
  ln -s "$REPO_DIR/bin/sec" "$TARGET_BIN"
  echo "Installed binary ($MODE): $TARGET_BIN -> $REPO_DIR/bin/sec"
else
  cp -L "$REPO_DIR/bin/sec" "$TARGET_BIN"
  chmod 755 "$TARGET_BIN"
  mkdir -p "$DATA_DIR"
  rm -rf "$DATA_DIR/sec"
  cp -R "$REPO_DIR/sec" "$DATA_DIR/sec"
  find "$DATA_DIR/sec" -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true
  echo "Installed binary ($MODE): $TARGET_BIN (package: $DATA_DIR/sec)"
fi

if [ "$INSTALL_SKILL" -eq 1 ]; then
  mkdir -p "$(dirname -- "$SKILL_DIR")"
  if [ -L "$SKILL_DIR" ]; then
    rm -f "$SKILL_DIR"
  elif [ -d "$SKILL_DIR" ]; then
    rm -rf "$SKILL_DIR"
  elif [ -e "$SKILL_DIR" ]; then
    rm -f "$SKILL_DIR"
  fi

  if [ "$MODE" = "symlink" ]; then
    ln -s "$REPO_DIR/skills/sec" "$SKILL_DIR"
    echo "Installed skill ($MODE):  $SKILL_DIR -> $REPO_DIR/skills/sec"
  else
    cp -R "$REPO_DIR/skills/sec" "$SKILL_DIR"
    echo "Installed skill ($MODE):     $SKILL_DIR"
  fi
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Warning: 'python3' is not in PATH. sec requires Python 3.8+." >&2
fi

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
