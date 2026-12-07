#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd -- "$(dirname -- "$0")" && pwd -P)"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/sec"
SKILL_DIR="$HOME/.agents/skills/sec"
MODE="symlink"
INSTALL_SKILL=1
UNINSTALL=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --symlink          Symlink bin/sec and skills/sec from this repo (default)
  --copy             Copy files instead of symlinking
  --bin-dir DIR      Target bin directory (default: ${XDG_BIN_HOME:-~/.local/bin})
  --skill-dir DIR    Target skill directory (default: ~/.agents/skills/sec)
  --no-skill         Skip installing the Agent skill
  --uninstall        Remove installed sec binary and skill links/copies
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
  else
    cp -R "$REPO_DIR/skills/sec" "$SKILL_DIR"
  fi
  echo "Installed skill ($MODE):  $SKILL_DIR -> $REPO_DIR/skills/sec"
fi

if ! command -v sops >/dev/null 2>&1; then
  echo "Warning: 'sops' is not in PATH. Install 'sops' and 'age' before running sec." >&2
elif ! command -v age-keygen >/dev/null 2>&1; then
  echo "Warning: 'age-keygen' is not in PATH. Install 'age' to generate new keypairs with 'sec init'." >&2
fi

case ":${PATH:-}:" in
  *":$BIN_DIR:"*) ;;
  *) echo "Note: add $BIN_DIR to your PATH to invoke 'sec' directly." ;;
esac
