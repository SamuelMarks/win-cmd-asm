#!/bin/sh
# @file ci/run_win_bento_matrix.sh
# @brief Host Wine + ../bento Vagrant Windows live guest verification runner.
set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)"

BENTO_DIR_ARG="${BENTO_DIR:-$REPO_ROOT/../bento}"
BUILD_DIR_ARG="${BUILD_DIR:-$REPO_ROOT/build}"
SKIP_VAGRANT="${WIN_BENTO_SKIP_VAGRANT:-0}"

usage() {
  cat << 'EOF'
Usage: sh ./ci/run_win_bento_matrix.sh [OPTIONS]

Verifies WINCMD32.EXE, WINCMD64.EXE, WINCMD_ARM64.EXE, and companion PE utilities
against Host Wine (if available) and ../bento Vagrant Windows guests (e.g. bento/windows-11).

Options:
  --bento-dir <path>  Path to SamuelMarks/bento checkout (default: ../bento)
  --build-dir <path>  Path to win-cmd-asm build directory (default: ./build)
  --host-only         Run Host Wine verification without booting Vagrant Windows VM
  -h, --help          Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --bento-dir) BENTO_DIR_ARG="$2"; shift 2 ;;
    --build-dir) BUILD_DIR_ARG="$2"; shift 2 ;;
    --host-only) SKIP_VAGRANT=1; shift 1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

command -v ruby >/dev/null 2>&1 || { echo "ERROR: ruby is required in PATH" >&2; exit 1; }

BENTO_DIR="$BENTO_DIR_ARG" BUILD_DIR="$BUILD_DIR_ARG" WIN_BENTO_SKIP_VAGRANT="$SKIP_VAGRANT" ruby "$SCRIPT_DIR/win_bento_ci.rb"
