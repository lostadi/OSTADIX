#!/usr/bin/env bash
# O-lang cross-platform setup & bootstrap script
# Sets up dependencies, builds Rust + C17 + Python editions for the *current machine*,
# and builds the remaining host-supported components. Guest-lab execution stays
# explicit; setup never downloads or boots a foreign operating system.
#
# Supports: macOS, Windows (Git Bash/WSL), Debian/Ubuntu, Arch/CachyOS, Fedora, Gentoo,
#           NixOS, TinyCore, Alpine, openSUSE, Void, FreeBSD, and many others via fallbacks.
#
# Usage:
#   ./setup.sh                  # normal setup
#   ./setup.sh --minimal        # core only, no prompts for nix/extras
#   ./setup.sh --full --verify  # hosted + Nix + O-core tools, then hosted verification
#   ./setup.sh --with-guest-tools --with-ubuntu-vm
#   ./setup.sh --help
#
# After run, see the "Runnable forms" section printed at the end.
# Recommended for docker: docker run -it -v "$PWD:/ws" -w /ws debian bash -c 'apt update && apt install -y sudo curl && ./setup.sh --minimal --verify'

set -euo pipefail

INVOCATION_DIR="$PWD"
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_ROOT"

# --- Defaults ---
MINIMAL=false
RUNTIME_ONLY=false
FULL=false
YES=false
VERIFY=false
INSTALL_LOCAL_BINS=true
LOCAL_BIN_DIR="$HOME/.local/bin"
LOCAL_BIN_LABEL="~/.local/bin"
INSTALL_PREFIX=""
USER_INSTALL=false
INSTALL_MCP=true
INSTALL_MCP_SERVICE=true
INSTALL_EDITOR_SUPPORT=true
INSTALL_APPS=true
INSTALL_JNI=true
INSTALL_NOTEBOOK=true
BUILD_WORKSPACE_TOOLS=true
SKIP_OCORE=false
SKIP_HOSTED_RUNTIMES=false
DRY_RUN=false
WITH_NIX=false
NIX_EXPLICIT=false
SKIP_NIX=false
REPAIR_NIX_PROFILES=false
WITH_OCORE=false
WITH_OCORE_MEDIA=false
WITH_HOSTED_RUNTIMES=false
WITH_LINUX_KERNEL_TOOLS=false
WITH_GUEST_TOOLS=false
WITH_UBUNTU_VM=false
PERSIST_ENV=false
WRITE_ENV=true
CHECK_ONLY=false
VERIFY_OCORE=false
DEPS_ONLY=false
SKIP_SYSTEM_PACKAGES=false
WINDOWS_RERUN_REQUIRED=false
ENV_FILE="${OSTADIX_ENV_FILE:-$HOME/.config/ostadix/env.sh}"
ENV_FILE_GIVEN=false
GUESTS_DIR="${OSTADIX_GUESTS_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/ostadix/guests}"
PYTHON_ENV="${OSTADIX_PYTHON_ENV:-${XDG_DATA_HOME:-$HOME/.local/share}/ostadix/python}"

EVALUATOR_ALIAS=ostadix-evaluator
RUST_BIN_TARGETS=(O o-cli ostadix olangc ocorec o-link o-unlink ogit o-live-host o-node octl o-registry o-info ostadix-device ocore-kernel-world-record)
RUST_STALE_BINARIES=(O o o-cli olangc ocorec o-link olink o-unlink ogit o-live-host o-node octl o-registry o-info ostadix-device ocore-kernel-world-record o-notebook ostadix ostadix-shell "$EVALUATOR_ALIAS")
CARGO_BIN_DIR="${CARGO_HOME:-$HOME/.cargo}/bin"

# --- Arg parsing ---
usage() {
  local status="${1:-0}"
  cat <<EOF
O-lang setup script

Usage:
  ./install [minimal|runtime|full] [OPTIONS]
  ./setup.sh [OPTIONS]
  make install [PROFILE=minimal|runtime|full] [PREFIX=DIR] [ARGS="OPTIONS"]

Quick forms:
  ./install minimal             Core hosted tools (smallest useful setup)
  ./install runtime             O, o-cli, olangc, ocorec and the MCP server
  ./install full                Everything the host supports, including O-core tools
  ./install --dry-run           Print the exact plan for any form; change nothing
  ./install --prefix DIR        Put commands in DIR/bin instead of ~/.local/bin
  ./install --user              Say explicitly that commands go to ~/.local/bin (default)

Options:
  -h, --help                  Show this help
  -m, --minimal               Minimal hosted build; explicit --with-* flags still compose
  --runtime-only              Four core Rust commands + MCP; skip alternate editions and extras
  -f, --full                  Explicit complete profile (normal setup auto-selects host-supported components)
  -y, --yes                   Non-interactive for the profiles explicitly selected
  -v, --verify                Verify the hosted Rust, C17, AOT, and Python forms
  --with-nix                  Install/verify Nix (distro nix-bin on Debian-family riscv64)
  --no-nix                    Exclude Nix even when --full is selected
  --repair-nix-profiles       Archive recognized stale Nix profiles/backups before installation
  --with-ocore                Install Clang, LLD, ELF tools, and x86/AArch64 QEMU
  --with-ocore-media          Also install deterministic x86_64 UEFI-media tools
  --with-hosted-runtimes      Open-source backend runtimes and JDK (macOS/Debian; excludes licensed downloads)
  --with-linux-kernel-tools   Linux-only kernel development dependencies (tools, not sources)
  --with-guest-tools          QEMU/UEFI/image tools for the explicit pinned guest lab
  --with-ubuntu-vm            Also install Multipass for the ubuntu_vm^ backend
  --verify-ocore              Build and run the bounded x86 O-core QEMU smoke
  --check                     Non-installing capability check for selected profiles
  --deps-only                 Install dependencies/env only; skip Ostadix builds
  --no-system-packages        Use installed OS packages; still check capabilities before building
  --env-file PATH             Managed environment file (default: ~/.config/ostadix/env.sh); a leading ~/ is your home directory, ~user is refused
  --no-env                    Do not create the managed environment file
  --persist-env               Idempotently source the env file from the current shell rc
  --prefix DIR                Install native commands in DIR/bin (default: ~/.local/bin); a leading ~/ is your home directory,
                              ~user is refused, a relative DIR starts from the current directory;
                              the Cargo bin copy that --verify exercises is still refreshed
  --user                      Install native commands in ~/.local/bin (the default; excludes --prefix)
  --no-local-bins             Do not install native commands in ~/.local/bin
  --no-wrappers               Compatibility alias for --no-local-bins
  --no-mcp                    Do not build the ostadix-mcp server
  --no-mcp-service            With --full: do not set up the MCP HTTP service and its daily updater
  --no-editor-support         Skip syntax support for installed editors (alias: --no-syntax)
  --no-apps                   Skip standalone mobile/browser/Android app and Java tool builds
  --no-jni                    Skip the independent JNI runtime library
  --no-notebook               Skip the notebook feature and binary
  --no-ocore                  Skip automatic native O-core tool dependencies
  --no-hosted-runtimes        Skip automatic additional backend runtime dependencies
  --dry-run                   Print exact planned commands; make no changes

Examples:
  ./install minimal --dry-run
  ./install runtime --prefix "$HOME/ostadix" -y
  ./setup.sh
  ./setup.sh --minimal --verify
  ./setup.sh --full -y
  ./setup.sh --with-ocore --verify-ocore
  ./setup.sh --with-ocore-media --deps-only
  ./setup.sh --full --with-hosted-runtimes
  ./setup.sh --full --repair-nix-profiles --dry-run
  ./setup.sh --with-linux-kernel-tools --deps-only
  ./setup.sh --with-guest-tools --with-ubuntu-vm --deps-only
  ./setup.sh --full --dry-run

Scope:
  Guest tooling prepares the explicit pinned Alpine, FreeBSD, 9front, Guix,
  and Redox QEMU lab. Setup never downloads or boots an operating system.
  These host-side boots are not evidence that O-core governs foreign kernels.
  Nix profile repair preserves originals in a private recovery directory.
  It refuses custom profile content or an existing installation; --check and
  --dry-run never repair files. --yes alone does not authorize this repair.
EOF
  exit "$status"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help|help) usage 0 ;;
    minimal|-m|--minimal) MINIMAL=true; shift ;;
    runtime|--runtime-only) RUNTIME_ONLY=true; shift ;;
    full|-f|--full) FULL=true; shift ;;
    -y|--yes) YES=true; shift ;;
    -v|--verify) VERIFY=true; shift ;;
    --with-nix) WITH_NIX=true; NIX_EXPLICIT=true; SKIP_NIX=false; shift ;;
    --no-nix) SKIP_NIX=true; WITH_NIX=false; shift ;;
    --repair-nix-profiles) REPAIR_NIX_PROFILES=true; shift ;;
    --with-ocore) WITH_OCORE=true; shift ;;
    --with-ocore-media) WITH_OCORE_MEDIA=true; WITH_OCORE=true; shift ;;
    --with-hosted-runtimes) WITH_HOSTED_RUNTIMES=true; shift ;;
    --with-linux-kernel-tools) WITH_LINUX_KERNEL_TOOLS=true; shift ;;
    --with-guest-tools) WITH_GUEST_TOOLS=true; shift ;;
    --with-ubuntu-vm) WITH_UBUNTU_VM=true; shift ;;
    --verify-ocore) VERIFY_OCORE=true; WITH_OCORE=true; shift ;;
    --check) CHECK_ONLY=true; shift ;;
    --deps-only) DEPS_ONLY=true; shift ;;
    --no-system-packages) SKIP_SYSTEM_PACKAGES=true; shift ;;
    --env-file)
      [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || { echo "Error: --env-file requires a path (use ./-name or --env-file=-name for a name that starts with a dash)" >&2; usage 2; }
      ENV_FILE="$2"; ENV_FILE_GIVEN=true
      shift 2
      ;;
    --env-file=*) ENV_FILE="${1#*=}"; [[ -n "$ENV_FILE" ]] || usage 2; ENV_FILE_GIVEN=true; shift ;;
    --no-env) WRITE_ENV=false; shift ;;
    --persist-env) PERSIST_ENV=true; shift ;;
    --prefix)
      [[ $# -ge 2 && -n "${2//[[:space:]]/}" && "$2" != -* ]] || { echo "Error: --prefix requires a directory (use ./-name or --prefix=-name for a name that starts with a dash)" >&2; usage 2; }
      INSTALL_PREFIX="$2"
      shift 2
      ;;
    --prefix=*) INSTALL_PREFIX="${1#*=}"; [[ -n "${INSTALL_PREFIX//[[:space:]]/}" ]] || { echo "Error: --prefix requires a directory" >&2; usage 2; }; shift ;;
    --user) USER_INSTALL=true; shift ;;
    --no-local-bins|--no-wrappers) INSTALL_LOCAL_BINS=false; shift ;;
    --no-mcp) INSTALL_MCP=false; shift ;;
    --no-mcp-service) INSTALL_MCP_SERVICE=false; shift ;;
    --no-editor-support|--no-syntax) INSTALL_EDITOR_SUPPORT=false; shift ;;
    --no-apps) INSTALL_APPS=false; shift ;;
    --no-jni) INSTALL_JNI=false; shift ;;
    --no-notebook) INSTALL_NOTEBOOK=false; shift ;;
    --no-ocore) SKIP_OCORE=true; WITH_OCORE=false; shift ;;
    --no-hosted-runtimes) SKIP_HOSTED_RUNTIMES=true; WITH_HOSTED_RUNTIMES=false; shift ;;
    --dry-run) DRY_RUN=true; shift ;;
    *)
      echo "Unknown option: $1" >&2
      case "$1" in
        -*) ;;
        *) echo "Profiles are minimal, runtime and full; run ./install --help for every option." >&2 ;;
      esac
      usage 2
      ;;
  esac
done

if $RUNTIME_ONLY && { $MINIMAL || $FULL; }; then
  echo "Error: --runtime-only cannot be combined with --minimal or --full" >&2
  exit 2
fi

if $MINIMAL && $FULL; then
  echo "Error: --minimal and --full are mutually exclusive"
  exit 2
fi

# Resolve a user-supplied path the way an interactive shell would for its first
# word: a leading ~ or ~/ is $HOME, and ~user is refused (bash does not expand
# it after --opt=). A relative path starts from the directory the command was
# run in when the third argument is "invocation", which --prefix uses; other
# callers keep the historical meaning of a relative path, which is relative to
# the repository root this script changes into.
absolute_user_path() {
  local option="$1" value="$2" base="${3:-}"
  case "$value" in
    "~") printf '%s\n' "$HOME" ;;
    "~/"*) printf '%s\n' "$HOME/${value#"~/"}" ;;
    "~"*)
      echo "Error: $option does not expand $value; write the absolute path or use ~/..." >&2
      return 2
      ;;
    /*) printf '%s\n' "$value" ;;
    *)
      if [[ "$base" == invocation ]]; then
        printf '%s\n' "$INVOCATION_DIR/$value"
      else
        printf '%s\n' "$value"
      fi
      ;;
  esac
}

if $ENV_FILE_GIVEN; then
  ENV_FILE="$(absolute_user_path --env-file "$ENV_FILE")" || exit 2
fi
# A relative name that starts with a dash would be read as an option by the
# tools this path is handed to later. ./-name is the same file.
[[ "$ENV_FILE" != -* ]] || ENV_FILE="./$ENV_FILE"

if $USER_INSTALL && [[ -n "$INSTALL_PREFIX" ]]; then
  echo "Error: --user and --prefix are mutually exclusive" >&2
  exit 2
fi

if [[ -n "$INSTALL_PREFIX" ]]; then
  if ! $INSTALL_LOCAL_BINS; then
    echo "Error: --prefix cannot be combined with --no-local-bins or --no-wrappers" >&2
    exit 2
  fi
  INSTALL_PREFIX="$(absolute_user_path --prefix "$INSTALL_PREFIX" invocation)" || exit 2
  while [[ "$INSTALL_PREFIX" != "/" && "$INSTALL_PREFIX" == */ ]]; do INSTALL_PREFIX="${INSTALL_PREFIX%/}"; done
  if [[ -e "$INSTALL_PREFIX" && ! -d "$INSTALL_PREFIX" ]]; then
    echo "Error: --prefix is not a directory: $INSTALL_PREFIX" >&2
    exit 2
  fi
  if [[ -e "$INSTALL_PREFIX/bin" && ! -d "$INSTALL_PREFIX/bin" ]]; then
    echo "Error: --prefix bin path is not a directory: $INSTALL_PREFIX/bin" >&2
    exit 2
  fi
  # Fail before any build: the nearest existing ancestor must be a directory
  # this user can create entries in.
  prefix_ancestor="$INSTALL_PREFIX/bin"
  while [[ ! -e "$prefix_ancestor" && "$prefix_ancestor" != "/" ]]; do
    prefix_ancestor="$(dirname "$prefix_ancestor")"
  done
  if [[ ! -d "$prefix_ancestor" || ! -w "$prefix_ancestor" || ! -x "$prefix_ancestor" ]]; then
    echo "Error: --prefix cannot be created or written: $INSTALL_PREFIX/bin (nearest existing path $prefix_ancestor is not a writable directory)" >&2
    exit 2
  fi
  LOCAL_BIN_DIR="$INSTALL_PREFIX/bin"
  LOCAL_BIN_LABEL="$LOCAL_BIN_DIR"
fi

if $CHECK_ONLY && $DRY_RUN; then
  echo "Error: --check and --dry-run are mutually exclusive" >&2
  exit 2
fi

if $CHECK_ONLY && { $DEPS_ONLY || $VERIFY || $VERIFY_OCORE || $PERSIST_ENV; }; then
  echo "Error: --check cannot be combined with build, verification, or persistence actions" >&2
  exit 2
fi

if $DEPS_ONLY && { $VERIFY || $VERIFY_OCORE; }; then
  echo "Error: --deps-only cannot be combined with --verify or --verify-ocore" >&2
  exit 2
fi

if $PERSIST_ENV && ! $WRITE_ENV; then
  echo "Error: --persist-env cannot be combined with --no-env" >&2
  exit 2
fi

if $DRY_RUN || $CHECK_ONLY; then
  # Python may cache imports under HOME (Apple's system Python does so before
  # our helpers run). Read-only planning must suppress those writes as well.
  export PYTHONDONTWRITEBYTECODE=1
fi

if $FULL; then
  if ! $SKIP_OCORE; then WITH_OCORE=true; fi
  if ! $SKIP_NIX; then
    WITH_NIX=true
  fi
fi

if $MINIMAL || $RUNTIME_ONLY; then
  INSTALL_NOTEBOOK=false
  INSTALL_APPS=false
  INSTALL_JNI=false
  BUILD_WORKSPACE_TOOLS=false
fi

if $RUNTIME_ONLY; then
  RUST_BIN_TARGETS=(O o-cli olangc ocorec)
  # A small install never removes already-built tools from a full profile.
  RUST_STALE_BINARIES=(O o o-cli olangc ocorec "$EVALUATOR_ALIAS")
  INSTALL_EDITOR_SUPPORT=false
fi

if $INSTALL_NOTEBOOK; then
  RUST_BIN_TARGETS+=(o-notebook)
fi

echo "=== O-lang cross-platform setup ==="
echo "Project root: $PROJECT_ROOT"
echo "Host: $(uname -a)"
echo

# --- OS / Distro Detection ---
HOST_ARCH="$(uname -m)"
OS_TYPE="$(uname -s | tr '[:upper:]' '[:lower:]')"
DISTRO_ID=""
DISTRO_LIKE=""
DISTRO="unknown"
PLATFORM="unknown"

if [[ -f /etc/os-release ]]; then
  . /etc/os-release
  DISTRO_ID="${ID:-}"
  DISTRO_LIKE="${ID_LIKE:-$DISTRO_ID}"
fi

if [[ "$OS_TYPE" == "darwin" ]]; then
  PLATFORM="macos"
elif [[ "$OS_TYPE" == "linux" ]]; then
  PLATFORM="linux"
  if [[ "$DISTRO_ID" =~ (arch|manjaro|endeavouros|cachyos|garuda|artix) || "$DISTRO_LIKE" =~ arch ]]; then
    DISTRO="arch"
  elif [[ "$DISTRO_ID" =~ (ubuntu|debian|mint|pop|kali|parrot|raspbian|linuxmint) || "$DISTRO_LIKE" =~ debian ]]; then
    DISTRO="debian"
  elif [[ "$DISTRO_ID" =~ (fedora|centos|rhel|rocky|almalinux|nobara|ol|amzn) || "$DISTRO_LIKE" =~ (fedora|rhel) ]]; then
    DISTRO="fedora"
  elif [[ "$DISTRO_ID" == "gentoo" || "$DISTRO_LIKE" =~ gentoo ]]; then
    DISTRO="gentoo"
  elif [[ "$DISTRO_ID" == "nixos" ]]; then
    DISTRO="nixos"
  elif [[ "$DISTRO_ID" =~ (tinycore|core) ]]; then
    DISTRO="tinycore"
  elif [[ "$DISTRO_ID" == "alpine" || "$DISTRO_LIKE" =~ alpine ]]; then
    DISTRO="alpine"
  elif [[ "$DISTRO_ID" =~ (opensuse|suse) || "$DISTRO_LIKE" =~ suse ]]; then
    DISTRO="opensuse"
  elif [[ "$DISTRO_ID" == "void" ]]; then
    DISTRO="void"
  else
    DISTRO="unknown"
  fi
elif [[ "$OS_TYPE" =~ (freebsd|dragonfly|netbsd|openbsd) ]]; then
  PLATFORM="bsd"
  DISTRO="$OS_TYPE"
elif [[ "$OS_TYPE" =~ (mingw|msys|cygwin) ]]; then
  PLATFORM="windows"
  DISTRO="windows-bash"
else
  PLATFORM="unknown"
  DISTRO="unknown"
fi

# Test harnesses may inspect another host's dependency plan, but never let a
# stale environment variable redirect a real package-manager invocation.
if [[ -n "${OSTADIX_SETUP_PLATFORM:-}" || -n "${OSTADIX_SETUP_DISTRO:-}" || -n "${OSTADIX_SETUP_ARCH:-}" ]]; then
  if ! $DRY_RUN || [[ "${OSTADIX_SETUP_TEST_OVERRIDES:-}" != "1" ]]; then
    echo "Error: OSTADIX_SETUP_PLATFORM/DISTRO/ARCH are test-only and require --dry-run plus OSTADIX_SETUP_TEST_OVERRIDES=1." >&2
    exit 2
  fi
  PLATFORM="${OSTADIX_SETUP_PLATFORM:-$PLATFORM}"
  DISTRO="${OSTADIX_SETUP_DISTRO:-$DISTRO}"
  HOST_ARCH="${OSTADIX_SETUP_ARCH:-$HOST_ARCH}"
fi
RISCV_DEBIAN=false
if [[ "$PLATFORM:$DISTRO:$HOST_ARCH" == linux:debian:riscv64 ]]; then
  RISCV_DEBIAN=true
fi

# Normal setup builds the complete hosted codebase. Dependency profiles are
# selected only where this script has a concrete host package map; explicit
# --with-* requests retain their strict platform validation below.
if ! $MINIMAL && ! $RUNTIME_ONLY; then
  if ! $SKIP_NIX && [[ "$PLATFORM" == "macos" || "$PLATFORM" == "linux" ]]; then
    WITH_NIX=true
    if ! $RISCV_DEBIAN && [[ "$PLATFORM" == "linux" && "${EUID:-$(id -u)}" -eq 0 && ! -d /run/systemd/system ]] && \
        ! command -v nix >/dev/null 2>&1 && [[ ! -x /nix/var/nix/profiles/default/bin/nix ]] && ! $NIX_EXPLICIT && ! $FULL; then
      WITH_NIX=false
      echo "  [skip] automatic Nix installation: root without systemd cannot use the supported official single-user installer"
    fi
  fi
  if ! $SKIP_OCORE; then
    case "$PLATFORM:$DISTRO" in
      macos:*|linux:debian|linux:arch|linux:fedora|linux:gentoo|linux:nixos|linux:alpine|linux:void|bsd:*) WITH_OCORE=true ;;
      *) echo "  [skip] automatic O-core tool installation: no validated package map for $PLATFORM/$DISTRO (compiler remains included)" ;;
    esac
  fi
  if ! $SKIP_HOSTED_RUNTIMES; then
    case "$PLATFORM:$DISTRO" in
      macos:*|linux:debian) WITH_HOSTED_RUNTIMES=true ;;
      *) echo "  [skip] additional runtime package installation: no validated package map for $PLATFORM/$DISTRO; installed runtimes are still available" ;;
    esac
  fi
fi
# ostadix-core uses Unix permissions and its injector requires a Unix shell.
if [[ "$PLATFORM" == "windows" ]]; then
  BUILD_WORKSPACE_TOOLS=false
  echo "  [skip] workspace ostadix-shell command: Unix-only source; use WSL for this component"
fi

echo "Options: minimal=$MINIMAL runtime_only=$RUNTIME_ONLY full=$FULL yes=$YES verify=$VERIFY nix=$WITH_NIX ocore=$WITH_OCORE ocore_media=$WITH_OCORE_MEDIA hosted_runtimes=$WITH_HOSTED_RUNTIMES linux_kernel_tools=$WITH_LINUX_KERNEL_TOOLS guest_tools=$WITH_GUEST_TOOLS ubuntu_vm=$WITH_UBUNTU_VM verify_ocore=$VERIFY_OCORE check=$CHECK_ONLY deps_only=$DEPS_ONLY env=$WRITE_ENV persist_env=$PERSIST_ENV local_bins=$INSTALL_LOCAL_BINS mcp=$INSTALL_MCP mcp_service=$INSTALL_MCP_SERVICE editor_support=$INSTALL_EDITOR_SUPPORT notebook=$INSTALL_NOTEBOOK apps=$INSTALL_APPS jni=$INSTALL_JNI dry_run=$DRY_RUN${INSTALL_PREFIX:+ prefix=$INSTALL_PREFIX}"

if $WITH_NIX && [[ "$PLATFORM" != "macos" && "$PLATFORM" != "linux" ]]; then
  if $FULL && ! $NIX_EXPLICIT; then
    echo "Note: Nix is not auto-installed on $PLATFORM; continuing with the remaining --full profile."
    WITH_NIX=false
  else
    echo "Error: --with-nix is supported by this installer only on macOS and Linux." >&2
    exit 2
  fi
fi

if $WITH_HOSTED_RUNTIMES && ! $CHECK_ONLY && \
    [[ "$PLATFORM" != "macos" && !( "$PLATFORM" == "linux" && "$DISTRO" == "debian" ) ]]; then
  echo "Error: automatic --with-hosted-runtimes package installation is currently validated only for macOS/Homebrew and Debian-family hosts." >&2
  echo "Use --check on this host to inventory the required executables." >&2
  exit 2
fi

if $WITH_OCORE_MEDIA && ! $CHECK_ONLY && \
    [[ "$PLATFORM" != "macos" && !( "$PLATFORM" == "linux" && "$DISTRO" == "debian" ) ]]; then
  echo "Error: automatic --with-ocore-media installation is currently validated only for macOS/Homebrew and Debian-family hosts." >&2
  echo "Install GRUB x86_64 EFI/rescue modules, mtools, xorriso, and OVMF manually, then use --check." >&2
  exit 2
fi

echo "Detected: Platform=$PLATFORM Distro=$DISTRO (ID=$DISTRO_ID)"
echo

has_cmd() { command -v "$1" &>/dev/null; }

# mono-devel can be Architecture: all even where no native mono-runtime exists.
apt_has_candidate() {
  has_cmd apt-cache && LC_ALL=C apt-cache policy "$1" 2>/dev/null |
    awk '$1 == "Candidate:" && NF >= 2 && $2 != "(none)" {found=1} END {exit !found}'
}

print_command() {
  printf '[DRY]'
  printf ' %q' "$@"
  printf '\n'
}

run_cmd() {
  if $DRY_RUN; then
    print_command "$@"
  else
    "$@"
  fi
}

run_privileged() {
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    run_cmd "$@"
  elif has_cmd sudo; then
    run_cmd sudo "$@"
  elif $DRY_RUN; then
    print_command sudo "$@"
  else
    echo "Error: administrator access is required for: $*" >&2
    return 1
  fi
}

append_unique() {
  local array_name="$1"
  shift
  local candidate existing present
  for candidate in "$@"; do
    present=false
    eval "local current=(\"\${${array_name}[@]}\")"
    for existing in "${current[@]}"; do
      if [[ "$existing" == "$candidate" ]]; then
        present=true
        break
      fi
    done
    if ! $present; then
      eval "$array_name+=(\"\$candidate\")"
    fi
  done
}

remove_managed_file() {
  local path="$1"
  if [[ -d "$path" && ! -L "$path" ]]; then
    echo "  Skipping directory at managed file path: $path"
    return
  fi
  if [[ -e "$path" || -L "$path" ]]; then
    run_cmd rm -f "$path"
  elif $DRY_RUN; then
    echo "[DRY] rm -f $path"
  fi
}

directory_is_case_insensitive() {
  local dir="$1"
  mkdir -p "$dir"
  local lower="$dir/.olang_case_probe_$$"
  local upper="$dir/.OLANG_CASE_PROBE_$$"
  rm -f "$lower" "$upper"
  : > "$lower"
  local insensitive=false
  if [[ -e "$upper" ]]; then
    insensitive=true
  fi
  rm -f "$lower" "$upper"
  $insensitive
}

clean_rust_release_binaries() {
  echo ">>> Removing stale Rust release binaries..."
  for bin in "${RUST_STALE_BINARIES[@]}"; do
    remove_managed_file "$PROJECT_ROOT/target/release/$bin"
    remove_managed_file "$PROJECT_ROOT/target/release/$bin.exe"
    remove_managed_file "$PROJECT_ROOT/target/release/$bin.d"
  done
}

refresh_cargo_bin_binaries() {
  echo ">>> Installing native Rust binaries in $CARGO_BIN_DIR..."
  if [[ -n "${INSTALL_PREFIX:-}" ]]; then
    echo "  (--prefix does not move this step: the Cargo bin copy stays in place and is what --verify exercises)"
  fi
  # Bash 3.2 treats an empty array expansion as unset under `set -u`.
  local options=(--repo-root "$PROJECT_ROOT" --bin-dir "$CARGO_BIN_DIR")
  if ${RUNTIME_ONLY:-false}; then options+=(--runtime-only); fi
  if $DRY_RUN; then options+=(--dry-run); fi
  if $INSTALL_NOTEBOOK; then options+=(--include-notebook); fi
  if $BUILD_WORKSPACE_TOOLS; then options+=(--include-workspace-tools); fi
  python3 "$PROJECT_ROOT/scripts/install_native_binaries.py" "${options[@]}"
}

create_rust_alias_binaries() {
  echo ">>> Recreating Rust alias binaries..."
  local suffix=""
  if [[ "$PLATFORM" == "windows" || -f "$PROJECT_ROOT/target/release/o-cli.exe" ]]; then suffix=".exe"; fi
  if $DRY_RUN; then
    echo "[DRY] replace $PROJECT_ROOT/target/release/o$suffix from $PROJECT_ROOT/target/release/o-cli$suffix if filesystem is case-sensitive"
    return
  fi
  if directory_is_case_insensitive "$PROJECT_ROOT/target/release"; then
    echo "  target/release is case-insensitive; use o-cli for commands and O for raw evaluation. Installed O/o use the native front door."
    return
  fi
  cp "$PROJECT_ROOT/target/release/o-cli$suffix" "$PROJECT_ROOT/target/release/o$suffix"
  chmod +x "$PROJECT_ROOT/target/release/o$suffix"
}

# --- Install system dependencies (extended) ---
install_system_deps() {
  echo ">>> Installing system dependencies..."
  if $WITH_LINUX_KERNEL_TOOLS && [[ "$PLATFORM" != "linux" ]]; then
    echo "Error: --with-linux-kernel-tools is supported only on a Linux host." >&2
    echo "On macOS, use --with-guest-tools --with-ubuntu-vm for an isolated Linux development VM." >&2
    return 2
  fi
  if $WITH_GUEST_TOOLS && \
      [[ "$PLATFORM" != "macos" ]] && \
      [[ ! ( "$PLATFORM" == "linux" && "$DISTRO" == "debian" ) ]]; then
    echo "Error: automatic --with-guest-tools installation is validated only for macOS/Homebrew and Debian-family Linux hosts." >&2
    echo "Install QEMU, AArch64 UEFI firmware, and compression tools manually, then use --with-guest-tools --check." >&2
    return 2
  fi

  case "$PLATFORM" in
    macos)
      if ! has_cmd brew && ! $DRY_RUN; then
        echo "Homebrew not found. Please install it:"
        echo '  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"'
        return 1
      fi
      local mac_packages=(gcc make python@3.12 curl git pkg-config openssl sqlite)
      if $FULL; then
        append_unique mac_packages racket
      fi
      if $WITH_OCORE; then
        append_unique mac_packages llvm lld binutils qemu cmake
      fi
      if $WITH_OCORE_MEDIA; then
        append_unique mac_packages x86_64-elf-grub mtools xorriso
      fi
      if $WITH_HOSTED_RUNTIMES; then
        append_unique mac_packages node ruby racket ghc ocaml sbcl mono wabt wasmtime openjdk
      fi
      if $WITH_GUEST_TOOLS; then
        append_unique mac_packages qemu coreutils xz zstd xorriso
      fi
      # Setup installs only declared prerequisites. Avoid an implicit global
      # Homebrew update/cleanup of unrelated packages and caches.
      run_cmd env HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 \
        brew install --quiet "${mac_packages[@]}"
      if $WITH_HOSTED_RUNTIMES; then
        run_cmd env HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 \
          brew install octave
      fi
      if ! xcode-select -p >/dev/null 2>&1; then
        run_cmd xcode-select --install
      fi
      if $WITH_UBUNTU_VM && ! has_cmd multipass; then
        run_cmd env HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 \
          brew install --cask multipass
      fi
      ;;

    linux)
      case "$DISTRO" in
        debian)
          local debian_packages=(build-essential gcc g++ make python3 python3-pip python3-venv curl git pkg-config libssl-dev sqlite3 ca-certificates perl file)
          if $FULL; then
            append_unique debian_packages racket
          fi
          if $WITH_OCORE; then
            append_unique debian_packages clang lld llvm binutils qemu-system-x86 qemu-system-arm cmake
          fi
          if $WITH_OCORE_MEDIA; then
            append_unique debian_packages grub-efi-amd64-bin mtools ovmf xorriso
          fi
          run_privileged apt-get update -qq
          if $WITH_HOSTED_RUNTIMES; then
            append_unique debian_packages nodejs ruby racket ghc ocaml
            if $RISCV_DEBIAN; then
              if apt_has_candidate sbcl; then
                append_unique debian_packages sbcl
              elif apt_has_candidate clisp; then
                append_unique debian_packages clisp
              else
                append_unique debian_packages ecl
              fi
              if apt_has_candidate mono-runtime && apt_has_candidate mono-devel; then
                append_unique debian_packages mono-devel
              else
                echo "  [skip] Mono packages unavailable on riscv64. C# requires an installed .NET SDK or Mono."
              fi
            else
              append_unique debian_packages sbcl mono-devel
            fi
            append_unique debian_packages octave wabt default-jdk-headless python3-matplotlib
          fi
          if $WITH_GUEST_TOOLS; then
            append_unique debian_packages qemu-system-x86 qemu-system-arm qemu-efi-aarch64 qemu-utils gzip xz-utils zstd xorriso cpio squashfs-tools
          fi
          if $WITH_LINUX_KERNEL_TOOLS; then
            append_unique debian_packages openssl bc bison flex libelf-dev dwarves cpio rsync kmod libncurses-dev xz-utils zstd
          fi
          if $WITH_UBUNTU_VM; then
            append_unique debian_packages snapd
          fi
          if $RISCV_DEBIAN && $WITH_NIX && ! find_tool_path nix >/dev/null; then
            append_unique debian_packages nix-bin
          fi
          # NodeSource bundles npm; distro Node.js uses a separate package.
          if $WITH_HOSTED_RUNTIMES; then
            local nodejs_candidate=""
            if has_cmd apt-cache; then
              nodejs_candidate="$(LC_ALL=C apt-cache policy nodejs | awk '$1 == "Candidate:" {print $2}')"
            elif ! $DRY_RUN; then
              echo "Error: apt-cache is required to select Node.js packages." >&2
              return 1
            fi
            case "$nodejs_candidate" in
              *nodesource*) echo "  NodeSource selected: using its bundled npm." ;;
              *) append_unique debian_packages npm ;;
            esac
          fi
          local apt_options=(-y -qq)
          if $RISCV_DEBIAN; then apt_options+=(--no-remove); fi
          run_privileged apt-get install "${apt_options[@]}" --no-install-recommends "${debian_packages[@]}"
          if $WITH_HOSTED_RUNTIMES; then
            run_cmd /usr/bin/node --version
            run_cmd env PATH=/usr/bin:/bin /usr/bin/npm --version
          fi
          ;;

        arch)
          local arch_packages=(base-devel gcc make python python-pip curl git pkgconf openssl sqlite perl file)
          if $FULL; then
            append_unique arch_packages racket
          fi
          if $WITH_OCORE; then
            append_unique arch_packages clang lld llvm binutils qemu-full cmake
          fi
          if $WITH_GUEST_TOOLS; then
            append_unique arch_packages qemu-full gzip xz zstd
          fi
          if $WITH_LINUX_KERNEL_TOOLS; then
            append_unique arch_packages bc bison flex libelf pahole cpio rsync kmod ncurses xz zstd
          fi
          run_privileged pacman -S --noconfirm --needed "${arch_packages[@]}"
          ;;

        fedora)
          local fedora_packages=(gcc gcc-c++ make python3 python3-pip curl git openssl-devel pkgconf-pkg-config sqlite perl file)
          if $FULL; then
            append_unique fedora_packages racket
          fi
          if $WITH_OCORE; then
            append_unique fedora_packages clang lld llvm binutils qemu-system-x86 qemu-system-aarch64 qemu-img cmake
          fi
          if $WITH_GUEST_TOOLS; then
            append_unique fedora_packages qemu-system-x86 qemu-system-aarch64 qemu-img gzip xz zstd
          fi
          if $WITH_LINUX_KERNEL_TOOLS; then
            append_unique fedora_packages openssl bc bison flex elfutils-libelf-devel dwarves cpio rsync kmod ncurses-devel xz zstd
          fi
          run_privileged dnf install -y "${fedora_packages[@]}"
          ;;

        gentoo)
          local gentoo_packages=(sys-devel/gcc sys-devel/make dev-lang/python net-misc/curl dev-vcs/git dev-libs/openssl dev-db/sqlite dev-lang/perl sys-apps/file)
          if $FULL; then
            append_unique gentoo_packages dev-scheme/racket
          fi
          if $WITH_OCORE; then
            append_unique gentoo_packages sys-devel/clang sys-devel/lld sys-devel/llvm sys-devel/binutils app-emulation/qemu dev-build/cmake
          fi
          if $WITH_GUEST_TOOLS; then
            append_unique gentoo_packages app-emulation/qemu app-arch/gzip app-arch/xz-utils app-arch/zstd
          fi
          if $WITH_LINUX_KERNEL_TOOLS; then
            append_unique gentoo_packages sys-devel/bc sys-devel/bison sys-devel/flex dev-libs/elfutils dev-util/pahole app-arch/cpio net-misc/rsync sys-apps/kmod sys-libs/ncurses app-arch/xz-utils app-arch/zstd
          fi
          run_privileged emerge --quiet --ask=n "${gentoo_packages[@]}"
          ;;

        nixos)
          echo "NixOS: recommend managing via nixos-rebuild or home-manager."
          local nix_packages=(nixpkgs#rustup nixpkgs#gcc nixpkgs#gnumake nixpkgs#python3 nixpkgs#sqlite nixpkgs#curl nixpkgs#git nixpkgs#pkg-config nixpkgs#openssl nixpkgs#perl nixpkgs#file)
          if $FULL; then
            append_unique nix_packages nixpkgs#racket
          fi
          if $WITH_OCORE; then
            append_unique nix_packages nixpkgs#clang nixpkgs#lld nixpkgs#llvm nixpkgs#binutils nixpkgs#qemu nixpkgs#cmake
          fi
          if $WITH_GUEST_TOOLS; then
            append_unique nix_packages nixpkgs#qemu nixpkgs#gzip nixpkgs#xz nixpkgs#zstd
          fi
          if $WITH_LINUX_KERNEL_TOOLS; then
            append_unique nix_packages nixpkgs#bc nixpkgs#bison nixpkgs#flex nixpkgs#elfutils nixpkgs#pahole nixpkgs#cpio nixpkgs#rsync nixpkgs#kmod nixpkgs#ncurses nixpkgs#xz nixpkgs#zstd
          fi
          if has_cmd nix || $DRY_RUN; then
            run_cmd nix --extra-experimental-features "nix-command flakes" profile install "${nix_packages[@]}"
          else
            echo "Error: NixOS was detected but nix is not available on PATH." >&2
            return 1
          fi
          ;;

        tinycore)
          echo "TinyCore: minimal - run manually if needed:"
          echo "  tce-load -wi gcc make python3.12 sqlite3 curl git"
          if $FULL || $WITH_OCORE || $WITH_GUEST_TOOLS || $WITH_LINUX_KERNEL_TOOLS; then
            echo "Error: optional full/native/kernel profiles have no verified TinyCore package map." >&2
            return 2
          fi
          run_cmd tce-load -wi gcc make python3.12 sqlite3 curl git
          ;;

        alpine)
          local alpine_packages=(build-base gcc g++ make python3 py3-pip curl git openssl-dev pkgconf sqlite perl file)
          if $FULL; then
            append_unique alpine_packages racket
          fi
          if $WITH_OCORE; then
            append_unique alpine_packages clang lld llvm binutils qemu-system-x86_64 qemu-system-aarch64 qemu-img cmake
          fi
          if $WITH_GUEST_TOOLS; then
            append_unique alpine_packages qemu-system-x86_64 qemu-system-aarch64 qemu-img gzip xz zstd
          fi
          if $WITH_LINUX_KERNEL_TOOLS; then
            append_unique alpine_packages openssl bc bison flex elfutils-dev pahole cpio rsync kmod ncurses-dev xz zstd
          fi
          run_privileged apk add "${alpine_packages[@]}"
          ;;

        opensuse)
          if $WITH_OCORE || $WITH_GUEST_TOOLS; then
            echo "Error: the OpenSUSE Leap/Tumbleweed QEMU package split is not validated by this installer; install QEMU manually, then use --check." >&2
            return 2
          fi
          local suse_packages=(gcc gcc-c++ make python3 python3-pip curl git libopenssl-devel pkg-config sqlite3 perl file)
          if $FULL; then
            append_unique suse_packages racket
          fi
          if $WITH_OCORE; then
            append_unique suse_packages clang lld llvm binutils qemu qemu-tools cmake
          fi
          if $WITH_GUEST_TOOLS; then
            append_unique suse_packages qemu qemu-tools gzip xz zstd
          fi
          if $WITH_LINUX_KERNEL_TOOLS; then
            append_unique suse_packages openssl bc bison flex libelf-devel dwarves cpio rsync kmod ncurses-devel xz zstd
          fi
          run_privileged zypper --non-interactive install -l "${suse_packages[@]}"
          ;;

        void)
          local void_packages=(base-devel gcc make python3 python3-pip curl git openssl-devel pkg-config sqlite perl file)
          if $FULL; then
            append_unique void_packages racket
          fi
          if $WITH_OCORE; then
            append_unique void_packages clang lld llvm binutils qemu cmake
          fi
          if $WITH_GUEST_TOOLS; then
            append_unique void_packages qemu gzip xz zstd
          fi
          if $WITH_LINUX_KERNEL_TOOLS; then
            append_unique void_packages bc bison flex libelf-devel pahole cpio rsync kmod ncurses-devel xz zstd
          fi
          run_privileged xbps-install -Sy "${void_packages[@]}"
          ;;

        *)
          echo "Unknown Linux distro ($DISTRO_ID). Please manually install core build tools + python3 + sqlite3 + curl."
          if $WITH_OCORE || $WITH_GUEST_TOOLS || $WITH_LINUX_KERNEL_TOOLS; then
            echo "Required optional profile packages cannot be planned for this distro." >&2
            return 2
          fi
          ;;
      esac
      ;;

    bsd)
      echo "BSD ($DISTRO) detected."
      if has_cmd pkg; then
        local freebsd_packages=(gmake gcc python3 sqlite3 curl git pkgconf openssl perl5 file)
        if $FULL; then
          append_unique freebsd_packages racket
        fi
        if $WITH_OCORE || $WITH_GUEST_TOOLS; then
          append_unique freebsd_packages llvm binutils qemu cmake
        fi
        run_privileged pkg install -y "${freebsd_packages[@]}"
      elif has_cmd pkg_add || $DRY_RUN; then
        local openbsd_packages=(gmake gcc python sqlite3 curl git pkgconf)
        if $FULL; then
          append_unique openbsd_packages racket
        fi
        if $WITH_OCORE || $WITH_GUEST_TOOLS; then
          append_unique openbsd_packages llvm qemu cmake
        fi
        run_privileged pkg_add "${openbsd_packages[@]}"
      else
        echo "Error: no supported BSD package manager was found." >&2
        return 1
      fi
      ;;

    windows)
      echo "Windows bash env detected."
      echo "Best experience: use WSL2 (Ubuntu recommended) and re-run there."
      if has_cmd winget || $DRY_RUN; then
        run_cmd winget install --id Git.Git -e --silent --accept-package-agreements --accept-source-agreements
        run_cmd winget install --id Python.Python.3.12 -e --silent --accept-package-agreements --accept-source-agreements
        run_cmd winget install --id Rustlang.Rustup -e --silent --accept-package-agreements --accept-source-agreements
        run_cmd winget install --id SQLite.SQLite -e --silent --accept-package-agreements --accept-source-agreements
        run_cmd winget install --id Microsoft.VisualStudio.2022.BuildTools -e --silent --accept-package-agreements --accept-source-agreements --override "--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools"
        if $WITH_OCORE || $WITH_GUEST_TOOLS; then
          run_cmd winget install --id LLVM.LLVM -e --silent --accept-package-agreements --accept-source-agreements
          run_cmd winget install --id SoftwareFreedomConservancy.QEMU -e --silent --accept-package-agreements --accept-source-agreements
        fi
        if $FULL; then
          run_cmd winget install --id Racket.Racket -e --silent --accept-package-agreements --accept-source-agreements
        fi
        if $WITH_UBUNTU_VM; then
          run_cmd winget install --id Canonical.Multipass -e --silent --accept-package-agreements --accept-source-agreements
        fi
      else
        echo "Error: winget is required for automatic setup on Windows; use WSL2 or install prerequisites manually." >&2
        return 1
      fi
      echo "Restart your terminal after installs and re-run this script inside the project."
      if ! $DRY_RUN; then
        WINDOWS_RERUN_REQUIRED=true
      fi
      ;;

    *)
      echo "Unsupported platform. Install gcc/clang + make + python3 + sqlite3 + curl + git manually."
      return 2
      ;;
  esac
}

# Distro Rust can predate the lockfile format and the workspace MSRV.
# Ask the selected tools directly and keep read-only probes offline.
rust_tool_sufficient() {
  local tool="$1" minimum version
  minimum="$(awk -F'"' '/^rust-version[[:space:]]*=/ {print $2; exit}' "$PROJECT_ROOT/Cargo.toml")" || return 1
  version="$("$tool" --version 2>/dev/null)" || return 1
  printf '%s\n' "$version" | awk -v name="$tool" -v minimum="$minimum" '
    NR == 1 && $1 == name && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$/ {
      if (split(minimum, need, "[.]") < 2) exit 1
      split($2, got, "[.]")
      for (i=1; i<=3; i++) {
        if (got[i]+0 != need[i]+0) exit (got[i]+0 < need[i]+0)
      }
      exit 0
    }
    {exit 1}'
}

rust_available() {
  has_cmd cargo || return 1
  if has_cmd rustup; then return 0; fi
  # Only the small profiles work without rustup. Do not dispatch tools
  # during a dry run, even when the caller already has distro Rust.
  if ! $MINIMAL && ! $RUNTIME_ONLY; then return 1; fi
  if $DRY_RUN; then return 0; fi
  rust_tool_sufficient cargo && rust_tool_sufficient rustc
}

install_rust() {
  if rust_available; then
    echo "Rust/Cargo already present."
  elif $DRY_RUN; then
    echo "[DRY] download the official rustup installer over TLS"
    echo "[DRY] run rustup-init -y --default-toolchain stable --no-modify-path"
  else
    echo ">>> Installing Rust (rustup)..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --no-modify-path
    # shellcheck disable=SC1090
    source "${CARGO_HOME:-$HOME/.cargo}/env" 2>/dev/null || true
    export PATH="$CARGO_BIN_DIR:$PATH"
    hash -r 2>/dev/null || true
  fi

  if has_cmd rustup || $DRY_RUN; then
    if ! $MINIMAL && ! $RUNTIME_ONLY; then
      run_cmd rustup component add rustfmt clippy
      run_cmd rustup target add wasm32-wasip1
    fi
  fi
}

install_hosted_runtime_extras() {
  if ! $WITH_HOSTED_RUNTIMES; then
    return
  fi
  if [[ "$PLATFORM" == "linux" && "$DISTRO" == "debian" ]] && \
      ! has_cmd wasmtime && ! has_cmd wasmer; then
    run_cmd cargo install --locked wasmtime-cli
  fi
}

install_session_tools() {
  # shpool keeps long builds and agent sessions alive across disconnects without
  # tmux's key traps. Linux only; it installs into the cargo bin directory.
  if ${MINIMAL} || ${RUNTIME_ONLY} || [[ "${PLATFORM}" != "linux" ]]; then
    return
  fi
  if ! has_cmd shpool && [[ ! -x "${CARGO_BIN_DIR}/shpool" ]]; then
    run_cmd cargo install --locked shpool || \
      echo "Warning: shpool install failed; continuing without it." >&2
  fi
}

preflight_nix_profiles() {
  if ! $WITH_NIX; then return 0; fi
  # Existing installations normally retain these backups. Use the same binary
  # discovery as install_nix, without sourcing shell profiles in read-only modes.
  if [[ -n "$(find_tool_path nix 2>/dev/null || true)" ]]; then return 0; fi
  local profile conflict=false python_path helper status
  for profile in /etc/bashrc /etc/profile.d/nix.sh /etc/zshrc /etc/bash.bashrc /etc/zsh/zshrc; do
    if [[ -e "$profile.backup-before-nix" || -L "$profile.backup-before-nix" ]]; then
      conflict=true
      echo "Nix installer backup conflict: $profile.backup-before-nix" >&2
    fi
  done
  if ! $conflict; then return 0; fi
  python_path="$(find_tool_path python3 2>/dev/null || true)"
  if [[ -z "$python_path" ]]; then
    echo "Error: stale Nix profile backups block installation. Install Python 3 to inspect them with --repair-nix-profiles, or recover them manually; --no-nix skips Nix." >&2
    return 1
  fi
  helper="$PROJECT_ROOT/scripts/nix_profile_recovery.py"
  if $CHECK_ONLY || ! $REPAIR_NIX_PROFILES; then
    "$python_path" "$helper"
  elif $DRY_RUN; then
    "$python_path" "$helper" --repair --dry-run
  else
    status=0
    "$python_path" "$helper" --plan-repair || status=$?
    case "$status" in
      0) return 0 ;;
      3) run_privileged "$python_path" "$helper" --repair ;;
      *) return "$status" ;;
    esac
  fi
}

source_nix_profile() {
  local profile
  for profile in \
    /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh \
    "$HOME/.nix-profile/etc/profile.d/nix.sh"; do
    if [[ -f "$profile" ]]; then
      set +u
      # shellcheck disable=SC1090
      source "$profile"
      set -u
      hash -r 2>/dev/null || true
      return 0
    fi
  done
  return 1
}

install_nix() {
  if ! $WITH_NIX; then
    echo ">>> Skipping Nix (select --with-nix or --full to install it)."
    return
  fi

  if $DRY_RUN; then
    local planned_nix
    planned_nix="$(find_tool_path nix 2>/dev/null || true)"
    if [[ -n "$planned_nix" ]]; then
      print_command "$planned_nix" --version
      print_command "$planned_nix" --extra-experimental-features nix-command eval --raw --expr 'toString (1 + 1)'
      return
    fi
  else
    source_nix_profile || true
  fi
  local nix_command
  nix_command="$(find_tool_path nix 2>/dev/null || true)"
  if [[ -n "$nix_command" ]]; then
    echo "Nix already present: $nix_command"
  elif $RISCV_DEBIAN; then
    if $DRY_RUN && ! $SKIP_SYSTEM_PACKAGES; then
      print_command nix --version
      print_command nix --extra-experimental-features nix-command eval --raw --expr 'toString (1 + 1)'
      return
    fi
    echo "Error: riscv64 requires distro nix-bin. Install it or select --no-nix." >&2
    return 1
  elif $DRY_RUN; then
    echo "[DRY] download https://nixos.org/nix/install to a temporary file over TLS"
    if [[ "$PLATFORM" == "macos" || ( "$PLATFORM" == "linux" && -d /run/systemd/system ) ]]; then
      if $YES; then
        echo "[DRY] sh <nix-installer> --daemon --yes"
      else
        echo "[DRY] sh <nix-installer> --daemon"
      fi
    elif [[ "$PLATFORM" == "linux" ]]; then
      if $YES; then
        echo "[DRY] sh <nix-installer> --no-daemon --yes"
      else
        echo "[DRY] sh <nix-installer> --no-daemon"
      fi
    else
      echo "Error: the official Nix installer profile is supported here only on macOS and Linux." >&2
      return 2
    fi
    return
  else
    local installer
    local nix_install_args=()
    installer="$(mktemp "${TMPDIR:-/tmp}/ostadix-nix-install.XXXXXX")"
    if [[ "$PLATFORM" == "macos" || ( "$PLATFORM" == "linux" && -d /run/systemd/system ) ]]; then
      nix_install_args+=(--daemon)
    elif [[ "$PLATFORM" == "linux" ]]; then
      if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        rm -f "$installer"
        echo "Error: refusing a root-owned single-user Nix install; configure a multi-user/systemd host or run as an unprivileged user." >&2
        return 2
      fi
      nix_install_args+=(--no-daemon)
    else
      rm -f "$installer"
      echo "Error: the official Nix installer profile is supported here only on macOS and Linux." >&2
      return 2
    fi
    if $YES; then
      nix_install_args+=(--yes)
    fi
    echo ">>> Downloading the current official Nix installer over TLS (nixos.org trust boundary)..."
    (
      trap 'rm -f "$installer"' EXIT HUP INT TERM
      curl --proto '=https' --tlsv1.2 -fsSL --retry 3 \
        https://nixos.org/nix/install -o "$installer"
      sh "$installer" "${nix_install_args[@]}"
    ) || return $?
    source_nix_profile || true
  fi

  nix_command="$(find_tool_path nix 2>/dev/null || true)"
  if [[ -z "$nix_command" ]]; then
    echo "Error: Nix installation completed but nix is still unavailable; start a fresh shell and re-run --check." >&2
    return 1
  fi
  "$nix_command" --version
  local nix_probe
  nix_probe="$("$nix_command" --extra-experimental-features nix-command eval --raw --expr 'toString (1 + 1)')"
  if [[ "$nix_probe" != "2" ]]; then
    echo "Error: network-free Nix evaluation returned an unexpected result: $nix_probe" >&2
    return 1
  fi
}

install_ubuntu_vm_tools() {
  if ! $WITH_UBUNTU_VM || [[ "$PLATFORM" == "macos" || "$PLATFORM" == "windows" ]]; then
    return
  fi
  if has_cmd multipass; then
    echo "Multipass already present."
    return
  fi
  if [[ "$PLATFORM" != "linux" ]]; then
    echo "Error: Multipass installation is supported by this script only on macOS, Linux, and Windows." >&2
    return 2
  fi
  if [[ "$DISTRO" != "debian" ]] && ! has_cmd multipass; then
    echo "Error: automatic Multipass installation is currently supported only on Debian-family Linux hosts." >&2
    return 2
  fi
  if has_cmd snap || $DRY_RUN; then
    if has_cmd systemctl || $DRY_RUN; then
      run_privileged systemctl enable --now snapd.socket
    fi
    run_privileged snap install multipass
  else
    echo "Error: --with-ubuntu-vm requires Multipass; install snapd/Multipass, then re-run --check." >&2
    return 1
  fi
}

build_rust() {
  echo ">>> Building Rust edition (--release)..."
  clean_rust_release_binaries
  local cargo_args=(build --release --locked --package ostadix --target-dir "$PROJECT_ROOT/target")
  if $INSTALL_NOTEBOOK; then
    cargo_args+=(--features notebook --bin o-notebook)
  fi
  for bin in "${RUST_BIN_TARGETS[@]}"; do
    cargo_args+=(--bin "$bin")
  done
  run_cmd cargo "${cargo_args[@]}"
  if $BUILD_WORKSPACE_TOOLS; then
    run_cmd cargo build --release --locked --package ostadix-shell --bins --target-dir "$PROJECT_ROOT/target"
  fi
  create_rust_alias_binaries
  refresh_cargo_bin_binaries
  echo "Rust build done → target/release/"
}

build_c() {
  echo ">>> Building C17 edition..."
  if [[ -d c_cpp ]]; then
    remove_managed_file "$PROJECT_ROOT/c_cpp/O"
    remove_managed_file "$PROJECT_ROOT/c_cpp/olangc"
    if $DRY_RUN; then
      echo "[DRY] Would build C17 edition in $PROJECT_ROOT/c_cpp"
      return
    fi
    local make_command="make"
    if [[ "$PLATFORM" == "bsd" ]] && has_cmd gmake; then
      make_command="gmake"
    fi
    (cd c_cpp && "$make_command" -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)" || "$make_command")
    echo "C edition done → ./c_cpp/O and ./c_cpp/olangc"
  fi
}

build_mcp_server() {
  if ! $INSTALL_MCP; then return; fi
  local mcp_dir="$PROJECT_ROOT/mcp/ostadix_lang_mcp_server"
  if [[ ! -f "$mcp_dir/Cargo.toml" ]]; then
    echo ">>> Skipping ostadix-mcp (no $mcp_dir/Cargo.toml)"
    return
  fi
  echo ">>> Building ostadix-mcp server (--release, --locked)..."
  local mcp_suffix=""
  if [[ "$PLATFORM" == "windows" || -f "$mcp_dir/target/release/ostadix-mcp.exe" ]]; then mcp_suffix=".exe"; fi
  local mcp_native_name="ostadix-mcp$mcp_suffix"
  # --locked: fail rather than silently re-resolve deps against crates.io, so
  # a build today and a build in a year off the same commit produce the same
  # binary modulo toolchain drift. This crate has its own Cargo.lock (rmcp is
  # pre-1.0 and moves fast) — deliberately not folded into the root
  # workspace so its dependency set can't bleed into the main O-lang build.
  run_cmd cargo build --release --locked --manifest-path "$mcp_dir/Cargo.toml" --target-dir "$mcp_dir/target"
  if $INSTALL_LOCAL_BINS && ! $DRY_RUN; then
    local mcp_bin="$mcp_dir/target/release/$mcp_native_name"
    if [[ -f "$mcp_bin" ]]; then
      mkdir -p "${LOCAL_BIN_DIR:-$HOME/.local/bin}"
      local mcp_temporary="${LOCAL_BIN_DIR:-$HOME/.local/bin}/.ostadix-mcp.$$"
      cp "$mcp_bin" "$mcp_temporary"
      chmod +x "$mcp_temporary"
      mv -f "$mcp_temporary" "${LOCAL_BIN_DIR:-$HOME/.local/bin}/$mcp_native_name"
      echo "  native server → ${LOCAL_BIN_LABEL:-~/.local/bin}/$mcp_native_name"
      remove_managed_file "${LOCAL_BIN_DIR:-$HOME/.local/bin}/ostadix-mcp-client"
      cp "$PROJECT_ROOT/scripts/ostadix_mcp_client.py" "${LOCAL_BIN_DIR:-$HOME/.local/bin}/ostadix-mcp-client"
      chmod +x "${LOCAL_BIN_DIR:-$HOME/.local/bin}/ostadix-mcp-client"
      echo "  client → ${LOCAL_BIN_LABEL:-~/.local/bin}/ostadix-mcp-client"
    fi
  fi
  local gemini_mcp_bin="$mcp_dir/target/release/$mcp_native_name"
  if $INSTALL_LOCAL_BINS; then
    gemini_mcp_bin="${LOCAL_BIN_DIR:-$HOME/.local/bin}/$mcp_native_name"
  fi
  if $DRY_RUN; then
    echo "[DRY] if $HOME/.gemini exists, register ostadix in its settings.json using $gemini_mcp_bin"
  elif [[ ! -d "$HOME/.gemini" ]]; then
    echo "  Gemini MCP registration skipped (no existing $HOME/.gemini profile)"
  elif has_cmd python3 && [[ -f "$gemini_mcp_bin" ]]; then
    if ! python3 "$PROJECT_ROOT/scripts/configure_gemini_mcp.py" \
      --settings "$HOME/.gemini/settings.json" \
      --command "$gemini_mcp_bin"; then
      echo "  Warning: Gemini MCP registration failed; Ostadix setup will continue" >&2
    fi
  else
    echo "  Gemini MCP registration skipped (python3 or server binary unavailable)"
  fi
  echo "MCP build done → $mcp_dir/target/release/$mcp_native_name"
}

install_mcp_service() {
  if ! $FULL || ! $INSTALL_MCP || ! $INSTALL_MCP_SERVICE; then return; fi
  local installer="$PROJECT_ROOT/scripts/install_ostadix_mcp_service.sh"
  echo ">>> Setting up the MCP HTTP service and its daily updater (optional, --full)..."
  if [[ -n "${INSTALL_PREFIX:-}" ]]; then
    echo "  [skip] MCP service: not set up for a --prefix install; run $installer yourself if you want it"
    return
  fi
  if [[ ! -f "$installer" ]]; then
    echo "  [skip] MCP service: $installer is missing"
    return
  fi
  local -a service_args=(--platform "$PLATFORM")
  if $DRY_RUN; then service_args+=(--dry-run); fi
  if ! "${BASH:-bash}" "$installer" "${service_args[@]}"; then
    echo "  Warning: MCP service setup did not finish; the rest of the install is unaffected" >&2
  fi
}

install_editor_support() {
  if ! $INSTALL_EDITOR_SUPPORT; then
    echo ">>> Editor syntax support skipped (--no-editor-support)."
    return
  fi
  if ! has_cmd python3; then
    echo ">>> Editor syntax support skipped (python3 unavailable)."
    return
  fi
  echo ">>> Setting up syntax support for available editors..."
  local options=(--auto)
  if $CHECK_ONLY; then
    options+=(--check)
  elif $DRY_RUN; then
    options+=(--dry-run)
  fi
  # This optional component never installs editors or changes shell cat. The
  # installer drops sudo/doas privileges before updating login-user settings.
  if ! python3 "$PROJECT_ROOT/tools/syntax/install.py" "${options[@]}"; then
    echo "  Warning: some editor syntax support could not be installed; rerun tools/syntax/install.py for details. Setup will continue." >&2
  fi
}

setup_host_components() {
  if ${RUNTIME_ONLY:-false}; then
    echo ">>> Runtime-only components: O, o-cli, olangc, ocorec; optional component builds skipped."
    return
  fi
  echo ">>> Independent component capability plan..."
  local options=(--repo-root "$PROJECT_ROOT")
  if ! $INSTALL_APPS; then options+=(--no-apps); fi
  if ! $INSTALL_JNI; then options+=(--no-jni); fi
  if $MINIMAL; then
    options+=(--no-native)
  elif $SKIP_OCORE; then
    options+=(--no-kernel)
  fi
  if ! $INSTALL_LOCAL_BINS; then options+=(--no-local-bins); fi
  if [[ -n "${INSTALL_PREFIX:-}" ]]; then options+=(--local-bin-dir "${LOCAL_BIN_DIR:-$HOME/.local/bin}"); fi
  if $CHECK_ONLY || $DEPS_ONLY; then
    options+=(--check)
  elif $DRY_RUN; then
    options+=(--dry-run --assume-wasi)
  fi
  python3 "$PROJECT_ROOT/scripts/setup_components.py" "${options[@]}"
}

setup_python() {
  echo ">>> Checking the repository-local Python reference edition..."
  if $DRY_RUN; then
    echo "[DRY] verify python3 can import the repository-local o_lang package"
    if ! $MINIMAL; then
      echo "[DRY] if matplotlib is absent, create the managed Ostadix Python virtual environment and install matplotlib"
    fi
    return
  fi
  if has_cmd python3; then
    if [[ -f o_lang/__init__.py ]]; then
      PYTHONPATH="$PROJECT_ROOT${PYTHONPATH:+:$PYTHONPATH}" \
        python3 -c 'import o_lang; print("  Python reference edition", o_lang.__version__)'
    fi
    if ! $MINIMAL && ! python3 -c 'import matplotlib' >/dev/null 2>&1; then
      local python_env="$PYTHON_ENV"
      if [[ -e "$python_env" && ! -f "$python_env/pyvenv.cfg" ]]; then
        echo "  [skip] Python plotting dependency: $python_env is an existing unmanaged path; set OSTADIX_PYTHON_ENV to a new path"
      else
        if [[ ! -x "$python_env/bin/python" ]]; then
          run_cmd python3 -m venv "$python_env"
        fi
        run_cmd "$python_env/bin/python" -m pip install matplotlib
        local python_command
        python_command="$(command -v python3)"
        if [[ -z "${VIRTUAL_ENV:-}${CONDA_PREFIX:-}" && "$python_command" != "$HOME/"* ]]; then
          export PATH="$python_env/bin:$PATH"
        fi
        echo "  Python plotting support → $python_env (system Python unchanged)"
        if ! $WRITE_ENV; then
          printf '  Activate Python plotting support: source %q\n' "$python_env/bin/activate"
        fi
      fi
    fi
  fi
}

install_local_binaries() {
  if ! $INSTALL_LOCAL_BINS; then return; fi
  echo ">>> Installing native commands in ${LOCAL_BIN_LABEL:-~/.local/bin}..."
  local options=(--repo-root "$PROJECT_ROOT" --bin-dir "${LOCAL_BIN_DIR:-$HOME/.local/bin}")
  if ${RUNTIME_ONLY:-false}; then options+=(--runtime-only); else options+=(--include-c); fi
  if $DRY_RUN; then options+=(--dry-run); fi
  if $INSTALL_NOTEBOOK; then options+=(--include-notebook); fi
  if $BUILD_WORKSPACE_TOOLS; then options+=(--include-workspace-tools); fi
  python3 "$PROJECT_ROOT/scripts/install_native_binaries.py" "${options[@]}"
  if [[ -n "${INSTALL_PREFIX:-}" ]]; then
    printf 'Add to PATH if needed: export PATH=%q:"$PATH"\n' "${LOCAL_BIN_DIR:-$HOME/.local/bin}"
  else
    echo 'Add to PATH if needed: export PATH="$HOME/.local/bin:$PATH"'
  fi
}

find_tool_path() {
  local tool="$1"
  local resolved candidate
  resolved="$(command -v "$tool" 2>/dev/null || true)"
  if [[ -n "$resolved" ]]; then
    printf '%s\n' "$resolved"
    return 0
  fi
  for candidate in \
    "/opt/homebrew/opt/llvm/bin/$tool" \
    "/usr/local/opt/llvm/bin/$tool" \
    "/opt/homebrew/opt/openjdk/bin/$tool" \
    "/usr/local/opt/openjdk/bin/$tool" \
    "/nix/var/nix/profiles/default/bin/$tool" \
    "$HOME/.nix-profile/bin/$tool" \
    "/opt/homebrew/bin/$tool" \
    "/usr/local/bin/$tool"; do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

find_lld_path() {
  local candidate rust_sysroot rust_host
  if [[ -n "${OCORE_LLD:-}" && -x "${OCORE_LLD:-}" ]]; then
    printf '%s\n' "$OCORE_LLD"
    return 0
  fi
  if has_cmd rustc; then
    rust_sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    rust_host="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
    candidate="$rust_sysroot/lib/rustlib/$rust_host/bin/rust-lld"
    if [[ -n "$rust_sysroot" && -n "$rust_host" && -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  fi
  for candidate in \
    /opt/homebrew/opt/lld/bin/ld.lld \
    /opt/homebrew/opt/llvm/bin/ld.lld \
    /usr/local/opt/lld/bin/ld.lld \
    /usr/local/opt/llvm/bin/ld.lld; do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  find_tool_path ld.lld || find_tool_path lld
}

CHECK_FAILURES=0

check_any_tool() {
  local label="$1"
  shift
  local tool path
  for tool in "$@"; do
    path="$(find_tool_path "$tool" 2>/dev/null || true)"
    if [[ -n "$path" ]]; then
      printf '  [ok] %-28s %s\n' "$label" "$path"
      return 0
    fi
  done
  printf '  [missing] %s (%s)\n' "$label" "$*" >&2
  ((CHECK_FAILURES+=1))
  return 0
}

check_python_runtime() {
  local python_path python_version
  python_path="$(command -v python3 2>/dev/null || true)"
  python_version=""
  if [[ -n "$python_path" ]] && python_version="$("$python_path" -c \
      'import sys; print(".".join(str(v) for v in sys.version_info[:3])); sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
      2>/dev/null)"; then
    printf '  [ok] %-28s %s (%s)\n' "Python 3.10+" "$python_path" "$python_version"
  else
    printf '  [missing] Python 3.10+ (python3: %s)\n' "${python_version:-unavailable or unusable}" >&2
    echo '  Install Python 3.10 or newer and make it available as python3 on PATH, then rerun setup.' >&2
    ((CHECK_FAILURES+=1))
  fi
  return 0
}

check_lld() {
  local path
  path="$(find_lld_path 2>/dev/null || true)"
  if [[ -n "$path" ]]; then
    printf '  [ok] %-28s %s\n' "LLD linker" "$path"
  else
    echo "  [missing] LLD linker (rust-lld, ld.lld, or lld)" >&2
    ((CHECK_FAILURES+=1))
  fi
}

check_clang_target() {
  local target="$1"
  local clang_path temp_object
  clang_path="$(find_tool_path clang 2>/dev/null || true)"
  if [[ -z "$clang_path" ]]; then
    printf '  [missing] Clang target %s (clang unavailable)\n' "$target" >&2
    ((CHECK_FAILURES+=1))
    return
  fi
  temp_object="$(mktemp "${TMPDIR:-/tmp}/ostadix-clang-probe.XXXXXX")"
  if printf '.text\n.globl _start\n_start:\n' |
      "$clang_path" --target="$target" -x assembler -c -o "$temp_object" - >/dev/null 2>&1; then
    printf '  [ok] %-28s %s\n' "Clang target" "$target"
  else
    printf '  [missing] Clang cannot assemble target %s\n' "$target" >&2
    ((CHECK_FAILURES+=1))
  fi
  rm -f "$temp_object"
}

load_managed_environment() {
  if [[ -f "$ENV_FILE" ]]; then
    set +u
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    set -u
    export PATH="$CARGO_BIN_DIR:$PATH"
    hash -r 2>/dev/null || true
  fi
}

check_c_header() {
  local label="$1"
  local header="$2"
  local compiler temp_object
  compiler="$(find_tool_path cc 2>/dev/null || find_tool_path clang 2>/dev/null || find_tool_path gcc 2>/dev/null || true)"
  if [[ -z "$compiler" ]]; then
    printf '  [missing] %s (no C compiler)\n' "$label" >&2
    ((CHECK_FAILURES+=1))
    return
  fi
  temp_object="$(mktemp "${TMPDIR:-/tmp}/ostadix-header-probe.XXXXXX")"
  if printf '#include <%s>\nint main(void) { return 0; }\n' "$header" |
      "$compiler" -x c -c -o "$temp_object" - >/dev/null 2>&1; then
    printf '  [ok] %-28s %s\n' "$label" "$header"
  else
    printf '  [missing] %s (%s)\n' "$label" "$header" >&2
    ((CHECK_FAILURES+=1))
  fi
  rm -f "$temp_object"
}

check_capabilities() {
  CHECK_FAILURES=0
  echo ">>> Checking selected capabilities..."
  local rust_tool
  for rust_tool in rustc cargo; do
    if rust_tool_sufficient "$rust_tool"; then
      printf '  [ok] %-28s %s\n' "$rust_tool" "$(command -v "$rust_tool")"
    else
      echo "  [missing] $rust_tool is missing, broken or older than Cargo.toml rust-version. Use the toolchain in rust-toolchain.toml." >&2
      ((CHECK_FAILURES+=1))
    fi
  done
  check_any_tool "C compiler" cc clang gcc
  check_any_tool "Make" make gmake
  check_python_runtime
  check_any_tool "Git" git
  check_any_tool "curl" curl
  check_any_tool "SQLite CLI" sqlite3

  if ! $MINIMAL && ! $RUNTIME_ONLY; then
    if $FULL && ! $WITH_HOSTED_RUNTIMES; then check_any_tool "Racket backend" racket; fi
    if has_cmd rustup && rustup target list --installed | grep -Fxq wasm32-wasip1; then
      echo "  [ok] Rust WASI target             wasm32-wasip1"
    else
      echo "  [missing] Rust WASI target (wasm32-wasip1)" >&2
      ((CHECK_FAILURES+=1))
    fi
  fi

  if $WITH_NIX; then
    local nix_path nix_probe
    nix_path="$(find_tool_path nix 2>/dev/null || true)"
    check_any_tool "Nix" nix
    if [[ -n "$nix_path" ]]; then
      nix_probe="$("$nix_path" --extra-experimental-features nix-command eval --raw --expr 'toString (1 + 1)' 2>/dev/null || true)"
      if [[ "$nix_probe" == "2" ]]; then
        echo "  [ok] Nix evaluation              network-free 1 + 1"
      else
        echo "  [missing] Nix network-free evaluation failed" >&2
        ((CHECK_FAILURES+=1))
      fi
    fi
  fi

  if $WITH_OCORE; then
    check_any_tool "Clang" clang
    check_lld
    check_any_tool "ELF file inspector" file
    check_any_tool "nm" nm llvm-nm
    check_any_tool "objdump" objdump llvm-objdump
    check_any_tool "LLVM objdump" llvm-objdump
    check_any_tool "SHA-256 harness" shasum
    check_any_tool "CMake/CTest" cmake
    check_any_tool "x86_64 QEMU" qemu-system-x86_64
    check_any_tool "AArch64 QEMU" qemu-system-aarch64
    check_clang_target x86_64-unknown-none-elf
    check_clang_target aarch64-unknown-none-elf
  fi

  if $WITH_OCORE_MEDIA; then
    check_any_tool "GRUB x86_64 EFI builder" x86_64-elf-grub-mkstandalone grub-mkstandalone
    check_any_tool "GRUB rescue ISO builder" x86_64-elf-grub-mkrescue grub-mkrescue
    check_any_tool "FAT formatter" mformat
    check_any_tool "FAT copier" mcopy
    check_any_tool "ISO-9660 builder" xorriso
    check_any_tool "committed source snapshot extractor" tar
    local grub_efi_candidate=""
    local grub_efi_ready=false
    local grub_module=""
    for grub_efi_candidate in \
      "${OSTADIX_GRUB_EFI_DIRECTORY:-}" \
      /opt/homebrew/opt/x86_64-elf-grub/lib/x86_64-elf/grub/x86_64-efi \
      /usr/local/opt/x86_64-elf-grub/lib/x86_64-elf/grub/x86_64-efi \
      /usr/lib/grub/x86_64-efi; do
      if [[ -z "$grub_efi_candidate" || -L "$grub_efi_candidate" \
          || ! -d "$grub_efi_candidate" ]]; then
        continue
      fi
      grub_efi_ready=true
      for grub_module in modinfo.sh normal.mod multiboot2.mod; do
        if [[ -L "$grub_efi_candidate/$grub_module" \
            || ! -f "$grub_efi_candidate/$grub_module" ]]; then
          grub_efi_ready=false
          break
        fi
      done
      if $grub_efi_ready; then
        printf '  [ok] %-28s %s\n' "GRUB x86_64 EFI platform" "$grub_efi_candidate"
        break
      fi
    done
    if ! $grub_efi_ready; then
      echo "  [missing] GRUB x86_64 EFI platform directory with modinfo.sh, normal.mod, and multiboot2.mod" >&2
      ((CHECK_FAILURES+=1))
    fi
    local firmware_candidate=""
    local ovmf_resolver="$PROJECT_ROOT/ocore/kernel/resolve-x86_64-ovmf-code.sh"
    if [[ ! -L "$ovmf_resolver" && -f "$ovmf_resolver" ]]; then
      # shellcheck source=ocore/kernel/resolve-x86_64-ovmf-code.sh
      source "$ovmf_resolver"
      firmware_candidate="$(
        resolve_ostadix_x86_64_ovmf_code qemu-system-x86_64 2>/dev/null || true
      )"
    fi
    if [[ -n "$firmware_candidate" && ! -L "$firmware_candidate" \
        && -f "$firmware_candidate" ]]; then
      printf '  [ok] %-28s %s\n' "OVMF/edk2 firmware" "$firmware_candidate"
    else
      echo "  [missing] OVMF/edk2 x86_64 code firmware" >&2
      ((CHECK_FAILURES+=1))
    fi
  fi

  if $WITH_GUEST_TOOLS; then
    check_any_tool "AArch64 QEMU" qemu-system-aarch64
    check_any_tool "x86_64 QEMU" qemu-system-x86_64
    check_any_tool "QEMU image tool" qemu-img
    check_any_tool "gzip" gzip
    check_any_tool "xz" xz
    check_any_tool "zstd" zstd
    check_any_tool "ISO member extractor" xorriso
    if [[ "$PLATFORM" == "linux" ]]; then
      check_any_tool "SquashFS module extractor" unsquashfs
    fi
    local guest_firmware_candidate=""
    for guest_firmware_candidate in \
      "${OSTADIX_AARCH64_UEFI:-}" \
      /usr/share/qemu-efi-aarch64/QEMU_EFI.fd \
      /usr/share/AAVMF/AAVMF_CODE.fd \
      /usr/share/edk2/aarch64/QEMU_EFI.fd \
      /opt/homebrew/share/qemu/edk2-aarch64-code.fd \
      /usr/local/share/qemu/edk2-aarch64-code.fd; do
      if [[ -f "$guest_firmware_candidate" ]]; then
        printf '  [ok] %-28s %s\n' "AArch64 UEFI firmware" "$guest_firmware_candidate"
        break
      fi
    done
    if [[ ! -f "$guest_firmware_candidate" ]]; then
      echo "  [missing] AArch64 UEFI firmware for the FreeBSD lab" >&2
      ((CHECK_FAILURES+=1))
    fi
  fi

  if $WITH_HOSTED_RUNTIMES; then
    check_any_tool "Node.js" node nodejs
    check_any_tool "Ruby" ruby
    check_any_tool "Racket" racket
    check_any_tool "Haskell" runghc ghc
    check_any_tool "OCaml" ocaml ocamlopt ocamlc
    check_any_tool "Common Lisp" sbcl clisp ecl
    if [[ -n "$(find_tool_path dotnet 2>/dev/null || true)" ]]; then
      check_any_tool "C# runtime" dotnet
    elif $RISCV_DEBIAN && ! find_tool_path mcs >/dev/null && ! find_tool_path mono >/dev/null &&
        { ! apt_has_candidate mono-runtime || ! apt_has_candidate mono-devel; }; then
      echo "  [skip] C# unavailable (no riscv64 Mono packages or installed .NET SDK)"
    else
      check_any_tool "C# compiler" mcs
      check_any_tool "Mono runtime" mono
    fi
    check_any_tool "GNU Octave" octave
    check_any_tool "WebAssembly assembler" wat2wasm wasm-tools
    check_any_tool "WebAssembly runtime" wasmtime wasmer
    check_any_tool "Java runtime" java
    check_any_tool "Java compiler" javac
    echo "  [info] GNU Octave supports its own MATLAB-compatible subset; licensed MATLAB/Wolfram availability is reported separately"
  fi

  if $WITH_UBUNTU_VM; then
    check_any_tool "Multipass" multipass
  fi

  if $WITH_LINUX_KERNEL_TOOLS; then
    check_any_tool "bc" bc
    check_any_tool "Bison" bison
    check_any_tool "Flex" flex
    check_any_tool "OpenSSL" openssl
    check_any_tool "pahole" pahole
    check_any_tool "cpio" cpio
    check_any_tool "rsync" rsync
    check_any_tool "kmod" kmod modprobe
    check_c_header "libelf headers" libelf.h
    check_c_header "OpenSSL headers" openssl/ssl.h
    check_c_header "ncurses headers" ncurses.h
  fi

  if [[ "$CHECK_FAILURES" -gt 0 ]]; then
    echo "Capability check: $CHECK_FAILURES missing requirement(s)." >&2
    return 1
  fi
  echo "Capability check: PASS"
}

render_environment_file() {
  printf '# Managed by Ostadix-lang setup.sh. Regenerated during setup.\n'
  printf 'export O_LANG_ROOT=%q\n' "$PROJECT_ROOT"
  printf 'if [ -z "${OSTADIX_PYTHON_ENV:-}" ]; then export OSTADIX_PYTHON_ENV=%q; fi\n' "$PYTHON_ENV"
  cat <<'EOF'
export O_BACKENDS_DIR="$O_LANG_ROOT/backends"

# Activate either a daemon or single-user Nix installation when present.
if [ -f /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh ]; then
  . /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh
elif [ -f "$HOME/.nix-profile/etc/profile.d/nix.sh" ]; then
  . "$HOME/.nix-profile/etc/profile.d/nix.sh"
fi

_ostadix_prepend_path() {
  case ":$PATH:" in
    *":$1:"*) ;;
    *) PATH="$1:$PATH" ;;
  esac
}
# Put this directory first even when it is already present later. O admits
# the first python3 on PATH. A no-op prepend left Homebrew's python3 ahead
# after the rest of the shell rc ran.
_ostadix_prefer_path() {
  PATH=":$PATH:"
  PATH="${PATH//:$1:/:}"
  PATH="${PATH#:}"
  PATH="${PATH%:}"
  PATH="$1${PATH:+:}$PATH"
}
_ostadix_prepend_path "$O_LANG_ROOT/target/release"
_ostadix_prepend_path "${CARGO_HOME:-$HOME/.cargo}/bin"
_ostadix_prepend_path "$HOME/.local/bin"
EOF
  if [[ -n "${INSTALL_PREFIX:-}" ]]; then
    printf '_ostadix_prepend_path %q\n' "${LOCAL_BIN_DIR:-$HOME/.local/bin}"
  fi
  cat <<'EOF'
_ostadix_python_command="$(command -v python3 2>/dev/null || true)"
_ostadix_python_default=true
case "$_ostadix_python_command" in
  "$OSTADIX_PYTHON_ENV/bin/"*) ;;
  "$HOME/"*) _ostadix_python_default=false ;;
esac
if [ -z "${VIRTUAL_ENV:-}${CONDA_PREFIX:-}" ] && $_ostadix_python_default && [ -x "$OSTADIX_PYTHON_ENV/bin/python" ]; then
  _ostadix_prefer_path "$OSTADIX_PYTHON_ENV/bin"
fi
unset _ostadix_python_command _ostadix_python_default
for _ostadix_llvm_bin in \
  /usr/local/opt/llvm/bin \
  /opt/homebrew/opt/llvm/bin \
  /usr/local/opt/lld/bin \
  /opt/homebrew/opt/lld/bin \
  /usr/local/opt/openjdk/bin \
  /opt/homebrew/opt/openjdk/bin; do
  [ -d "$_ostadix_llvm_bin" ] && _ostadix_prepend_path "$_ostadix_llvm_bin"
done
export PATH

if [ -z "${OCORE_LLD:-}" ]; then
  for _ostadix_lld in \
    /opt/homebrew/opt/lld/bin/ld.lld \
    /opt/homebrew/opt/llvm/bin/ld.lld \
    /usr/local/opt/lld/bin/ld.lld \
    /usr/local/opt/llvm/bin/ld.lld; do
    if [ -x "$_ostadix_lld" ]; then
      export OCORE_LLD="$_ostadix_lld"
      break
    fi
  done
fi
unset _ostadix_llvm_bin _ostadix_lld
unset -f _ostadix_prepend_path _ostadix_prefer_path 2>/dev/null || true
EOF
  printf 'if [ -z "${OSTADIX_GUESTS_DIR:-}" ]; then export OSTADIX_GUESTS_DIR=%q; fi\n' "$GUESTS_DIR"
}

write_environment_file() {
  if ! $WRITE_ENV; then
    return
  fi
  local env_dir temp_env
  env_dir="$(dirname "$ENV_FILE")"
  if [[ -e "$ENV_FILE" && ! -f "$ENV_FILE" ]]; then
    echo "Error: managed environment path is not a regular file: $ENV_FILE" >&2
    return 1
  fi
  if [[ -f "$ENV_FILE" ]] &&
      ! grep -Fq '# Managed by Ostadix-lang setup.sh.' "$ENV_FILE"; then
    echo "Error: refusing to overwrite unmanaged environment file: $ENV_FILE" >&2
    return 1
  fi
  if $DRY_RUN; then
    echo "[DRY] write managed environment file: $ENV_FILE"
    render_environment_file | sed 's/^/[DRY] | /'
    return
  fi
  mkdir -p "$env_dir"
  temp_env="$(mktemp "$env_dir/.ostadix-env.XXXXXX")"
  if ! render_environment_file > "$temp_env"; then
    rm -f "$temp_env"
    return 1
  fi
  chmod 0644 "$temp_env"
  mv -f "$temp_env" "$ENV_FILE"
  echo "Managed environment → $ENV_FILE"
}

resolve_shell_rc() {
  if [[ -n "${OSTADIX_SHELL_RC:-}" ]]; then
    printf '%s\n' "$OSTADIX_SHELL_RC"
    return
  fi
  case "$(basename "${SHELL:-}")" in
    bash) printf '%s\n' "$HOME/.bashrc" ;;
    zsh) printf '%s\n' "${ZDOTDIR:-$HOME}/.zshrc" ;;
    *)
      echo "Error: --persist-env supports bash and zsh; set OSTADIX_SHELL_RC explicitly for another compatible shell." >&2
      return 2
      ;;
  esac
}

preflight_setup() {
  if $WITH_LINUX_KERNEL_TOOLS && [[ "$PLATFORM" != "linux" ]]; then
    echo "Error: --with-linux-kernel-tools is supported only on a Linux host." >&2
    return 2
  fi
  if $WRITE_ENV && ! $CHECK_ONLY; then
    if [[ -e "$ENV_FILE" && ! -f "$ENV_FILE" ]]; then
      echo "Error: managed environment path is not a regular file: $ENV_FILE" >&2
      return 1
    fi
    if [[ -f "$ENV_FILE" ]] &&
        ! grep -Fq '# Managed by Ostadix-lang setup.sh.' "$ENV_FILE"; then
      echo "Error: refusing to overwrite unmanaged environment file: $ENV_FILE" >&2
      return 1
    fi
  fi
  if $PERSIST_ENV; then
    local shell_rc env_quoted source_line expected_block actual_block
    shell_rc="$(resolve_shell_rc)"
    printf -v env_quoted '%q' "$ENV_FILE"
    source_line="[ -f $env_quoted ] && . $env_quoted"
    expected_block="$(printf '%s\n%s\n%s' '# >>> Ostadix environment >>>' "$source_line" '# <<< Ostadix environment <<<')"
    if [[ -f "$shell_rc" ]] && grep -Fq '# >>> Ostadix environment >>>' "$shell_rc"; then
      actual_block="$(sed -n '/^# >>> Ostadix environment >>>$/,/^# <<< Ostadix environment <<<$/{p;}' "$shell_rc")"
      if [[ "$actual_block" != "$expected_block" ]]; then
        echo "Error: found an incomplete or different Ostadix block in $shell_rc; edit it manually." >&2
        return 1
      fi
    fi
  fi
}

persist_environment_hook() {
  if ! $PERSIST_ENV; then
    return
  fi
  local shell_rc env_quoted source_line begin_marker end_marker
  begin_marker="# >>> Ostadix environment >>>"
  end_marker="# <<< Ostadix environment <<<"
  shell_rc="$(resolve_shell_rc)"
  printf -v env_quoted '%q' "$ENV_FILE"
  source_line="[ -f $env_quoted ] && . $env_quoted"

  if [[ -f "$shell_rc" ]] && grep -Fq "$begin_marker" "$shell_rc"; then
    if grep -Fq "$source_line" "$shell_rc" && grep -Fq "$end_marker" "$shell_rc"; then
      echo "Shell environment hook already present → $shell_rc"
      return
    fi
    echo "Error: found an incomplete or different Ostadix block in $shell_rc; edit it manually." >&2
    return 1
  fi
  if $DRY_RUN; then
    echo "[DRY] append managed environment hook to $shell_rc"
    printf '[DRY] | %s\n[DRY] | %s\n[DRY] | %s\n' \
      "$begin_marker" "$source_line" "$end_marker"
    return
  fi
  mkdir -p "$(dirname "$shell_rc")"
  {
    [[ ! -s "$shell_rc" ]] || printf '\n'
    printf '%s\n%s\n%s\n' "$begin_marker" "$source_line" "$end_marker"
  } >> "$shell_rc"
  echo "Shell environment hook → $shell_rc"
}

prepare_guest_lab() {
  if ! $WITH_GUEST_TOOLS; then
    return
  fi
  run_cmd mkdir -p "$GUESTS_DIR"
  echo "Guest lab directory: $GUESTS_DIR"
  echo "  Pinned Alpine/FreeBSD/9front/Guix/Redox media is fetched only by an explicit lab command."
  echo "  Supply any additional foreign media explicitly."
  echo "  No foreign OS image is downloaded or booted by setup.sh."
}

verify_ocore() {
  if ! $VERIFY_OCORE; then
    return
  fi
  if $DRY_RUN; then
    echo "[DRY] $PROJECT_ROOT/ocore/kernel/smoke-qemu.sh"
    return
  fi
  echo
  echo ">>> Verifying bounded x86_64 O-core boot under QEMU/TCG..."
  "$PROJECT_ROOT/ocore/kernel/smoke-qemu.sh"
}

verify_python_smoke() (
  # Installation must not depend on mutable examples or optional Lisp/JS tools.
  local smoke_dir output
  smoke_dir="$(mktemp -d "${TMPDIR:-/tmp}/ostadix-python-smoke.XXXXXX")" || return 1
  trap 'rm -rf -- "$smoke_dir"' EXIT
  printf 'O^(\npython^(\n__oval_result__ = 1 + 1\n)_python\n)_O\n' >"$smoke_dir/program.O"
  output="$(O_BACKENDS_DIR="$PROJECT_ROOT/backends" "$@" "$smoke_dir/program.O")" || return 1
  [[ "$output" == "2" || "$output" == "[number] 2" ]]
)

verify_runtime_only() {
  if $DRY_RUN; then
    echo "[DRY] Verify runtime-only native evaluator, plan, O-core help and MCP initialize/tools/list"
    return
  fi
  local smoke_args=(--root "$PROJECT_ROOT" --bin-dir "$PROJECT_ROOT/target/release")
  if $INSTALL_MCP; then
    smoke_args+=(--mcp-bin "$PROJECT_ROOT/mcp/ostadix_lang_mcp_server/target/release/ostadix-mcp")
  fi
  python3 "$PROJECT_ROOT/scripts/runtime_bundle.py" smoke "${smoke_args[@]}"
}

verify_runnable() {
  if ! $VERIFY; then return; fi
  if $RUNTIME_ONLY; then verify_runtime_only; return; fi
  if $DRY_RUN; then
    echo "[DRY] Would verify Rust, Rust-native backends, C, AOT, and Python runnable forms"
    return
  fi
  echo
  echo ">>> Verifying runnable forms (this may take a moment)..."
  local ok=0 fail=0
  local missing_shims="/tmp/o-no-such-backends-setup-$$"
  local verify_bin="/tmp/verify-o-rust-$$"
  local hosted_verify_dir
  hosted_verify_dir="$(mktemp -d "${TMPDIR:-/tmp}/ostadix-hosted-verify.XXXXXX")"
  rm -rf "$missing_shims"
  rm -f "$verify_bin"

  echo -n "Rust release interpreter: "
  if verify_python_smoke target/release/O 2>/dev/null; then echo "OK"; ((ok+=1)); else echo "FAIL"; ((fail+=1)); fi

  echo -n "Installed O on PATH: "
  if has_cmd O && "$(command -v O)" examples/bindings.O 2>/dev/null | grep -q "43"; then echo "OK"; ((ok+=1)); else echo "FAIL"; ((fail+=1)); fi

  echo -n "Installed hosted node/client CLIs: "
  if [[ -x "$CARGO_BIN_DIR/o-node" && -x "$CARGO_BIN_DIR/octl" ]] \
      && "$CARGO_BIN_DIR/o-node" serve --help >/dev/null 2>&1 \
      && "$CARGO_BIN_DIR/octl" node session --help >/dev/null 2>&1; then
    echo "OK"; ((ok+=1))
  else
    echo "FAIL"; ((fail+=1))
  fi

  echo -n "Hosted V2 identity and development-mTLS preflight: "
  if (
      trap 'rm -rf -- "$hosted_verify_dir"' EXIT HUP INT TERM
      "$CARGO_BIN_DIR/o-node" pki init \
        --directory "$hosted_verify_dir/pki" >/dev/null 2>&1 \
      && "$CARGO_BIN_DIR/o-node" identity init \
        --state-dir "$hosted_verify_dir/state" >/dev/null 2>&1 \
      && "$CARGO_BIN_DIR/octl" node session principal \
        --cert "$hosted_verify_dir/pki/client-cert.pem" \
        >"$hosted_verify_dir/principal.sha256" 2>/dev/null \
      && grep -Eq '^[0-9a-f]{64}$' "$hosted_verify_dir/principal.sha256" \
      && [[ -s "$hosted_verify_dir/state/node-signing-key.v2" \
         && -s "$hosted_verify_dir/state/node-signing-public.v2" ]]
    ); then
    echo "OK"; ((ok+=1))
  else
    echo "FAIL"; ((fail+=1))
  fi

  echo -n "Standalone O binary: "
  local standalone_bin
  standalone_bin="$(mktemp "${TMPDIR:-/tmp}/o-standalone-verify.XXXXXX")"
  rm -f "$standalone_bin"
  if cp target/release/O "$standalone_bin" && chmod +x "$standalone_bin" && (cd /tmp && "$standalone_bin" "$PROJECT_ROOT/examples/bindings.O" 2>/dev/null) | grep -q "43"; then
    echo "OK"
    ((ok+=1))
  else
    echo "FAIL"
    ((fail+=1))
  fi
  rm -f "$standalone_bin" 2>/dev/null || true

  echo -n "Rust-native Bash without shim dir: "
  if target/release/O examples/bash_hello.O "$missing_shims" 2>/dev/null | grep -q "hello from bash"; then echo "OK"; ((ok+=1)); else echo "FAIL"; ((fail+=1)); fi

  echo -n "Rust-native SQL without shim dir: "
  if target/release/O examples/sql_select.O "$missing_shims" 2>/dev/null | grep -q "2"; then echo "OK"; ((ok+=1)); else echo "FAIL"; ((fail+=1)); fi

  echo -n "Rust AOT (olangc): "
  if target/release/olangc examples/bash_hello.O -o "$verify_bin" >/dev/null 2>&1 && (cd /tmp && "$verify_bin" 2>/dev/null) | grep -q "hello from bash"; then
    echo "OK"; ((ok+=1))
  else
    echo "FAIL"; ((fail+=1))
  fi
  rm -f "$verify_bin" 2>/dev/null || true

  echo -n "C interp: "
  if [[ -x ./c_cpp/O ]] && verify_python_smoke ./c_cpp/O 2>/dev/null; then echo "OK"; ((ok+=1)); else echo "FAIL"; ((fail+=1)); fi

  echo -n "C AOT (olangc): "
  if [[ -x ./c_cpp/olangc ]] && ./c_cpp/olangc examples/trailing_expr.O -o "$verify_bin" 2>&1 | tail -1 >/dev/null && "$verify_bin" 2>/dev/null | grep -q "42"; then
    echo "OK"; ((ok+=1))
  else
    echo "FAIL"; ((fail+=1))
  fi
  rm -f "$verify_bin" 2>/dev/null || true

  echo -n "Python: "
  if verify_python_smoke python3 -m o_lang 2>/dev/null; then echo "OK"; ((ok+=1)); else echo "FAIL"; ((fail+=1)); fi

  echo "Verification: $ok passed, $fail failed."
  if [[ $fail -gt 0 ]]; then
    echo "Some verifications failed. Check output above." >&2
    return 1
  fi
}

# --- Main flow ---
if [[ -n "${CARGO_BUILD_TARGET:-}" ]]; then
  echo "Note: setup builds for the current host; ignoring ambient CARGO_BUILD_TARGET=$CARGO_BUILD_TARGET"
  unset CARGO_BUILD_TARGET
fi
preflight_setup
# The distro Nix package does not run the upstream shell-profile installer.
if ! $RISCV_DEBIAN; then preflight_nix_profiles; fi

# Non-interactive shells may put distro Cargo before the pinned rustup tools.
export PATH="$CARGO_BIN_DIR:$PATH"
hash -r 2>/dev/null || true

if $CHECK_ONLY; then
  export RUSTUP_AUTO_INSTALL=0
  install_editor_support
  setup_host_components
  check_capabilities
  exit $?
fi

if $SKIP_SYSTEM_PACKAGES; then
  echo ">>> Using installed system packages (--no-system-packages); capability checks remain enabled."
else
  install_system_deps
fi
if $WINDOWS_RERUN_REQUIRED; then
  echo "Setup paused after winget installation. Restart the terminal and re-run setup.sh."
  exit 0
fi
install_rust
install_hosted_runtime_extras
install_session_tools
if ! $SKIP_SYSTEM_PACKAGES; then install_ubuntu_vm_tools; fi

install_editor_support

install_nix
prepare_guest_lab
write_environment_file
if $WRITE_ENV && ! $DRY_RUN; then
  load_managed_environment
fi

if ! $DRY_RUN; then
  check_capabilities
fi
persist_environment_hook

if ! $DEPS_ONLY; then
  build_rust
  if ! $RUNTIME_ONLY; then build_c; fi
  build_mcp_server
  if ! $RUNTIME_ONLY; then setup_python; fi
  install_local_binaries
  setup_host_components
  verify_runnable
  verify_ocore
  install_mcp_service
fi

if $DEPS_ONLY; then setup_host_components; fi

echo
if $DRY_RUN; then
  echo "=== Dry run complete. No changes were made. ==="
elif $DEPS_ONLY; then
  echo "=== Dependency and environment setup complete. Ostadix builds were skipped. ==="
else
  echo "=== All done! O-lang is set up and runnable on this machine. ==="
fi
echo
echo "Quick starts:"
echo "  o examples/hello.O                    # native Rust command"
if ! $RUNTIME_ONLY; then
  echo "  o-c examples/hello.O                  # C edition"
  echo "  cargo run --package ostadix -- examples/hello.O"
  echo "  ./c_cpp/O examples/hello.O ./backends"
  echo "  ./c_cpp/olangc examples/hello.O -o /tmp/h && /tmp/h"
  echo "  python3 -m o_lang examples/hello.O"
fi
echo "  ostadix-mcp                           # MCP stdio server (capability discovery, full CLI access, jobs, and diagnostics)"
echo "  ostadix-mcp-client --list-tools        # persistent local bridge for agent function callers"
if $WRITE_ENV; then
  printf '  source %q                         # activate O_LANG_ROOT/tool paths now\n' "$ENV_FILE"
fi
if $WITH_OCORE; then
  echo "  ./setup.sh --with-ocore --check       # inspect native/QEMU capabilities"
  echo "  ./setup.sh --with-ocore --verify-ocore # bounded x86_64 QEMU/TCG smoke"
fi
if $WITH_OCORE_MEDIA; then
  echo "  o kernel media                         # deterministic GPT/UEFI image"
  echo "  o kernel smoke-media                   # exact image under OVMF/QEMU"
  echo "  o kernel prepare-write --image IMAGE --device DEVICE"
  echo "  # QEMU validation is not physical-machine or SMP evidence."
fi
if $WITH_GUEST_TOOLS; then
  echo "  Guest tools and explicit pinned-lab media use:"
  echo "    $GUESTS_DIR"
  echo "  python3 scripts/foreign_kernel_lab.py list"
  echo "  These host-side boots do not establish foreign-kernel support in O-core."
fi
echo
echo "For clean testing in docker (as mentioned in history):"
echo '  docker run -it -v "$PWD:/ws" -w /ws debian bash -c "apt-get update && apt-get install -y sudo curl && ./setup.sh --minimal --verify"'
echo

echo
echo "Compatibility per-OS entrypoints delegate to this canonical setup in ./setup/os/:"
echo "  setup-macos.sh, setup-debian.sh, setup-arch.sh (incl. CachyOS), setup-fedora.sh,"
echo "  setup-gentoo.sh, setup-nixos.sh, setup-tinycore.sh, setup-alpine.sh, setup-opensuse.sh,"
echo "  setup-void.sh, setup-freebsd.sh, setup-windows.sh"
echo "  See ./setup/os/README.md for details and usage."
