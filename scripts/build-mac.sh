#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
SCRIPTS_DIR="$REPO_ROOT/scripts"

usage() {
  cat <<'EOF'
Usage: ./scripts/build-mac.sh [options]

Build Peko release binaries and assemble a macOS DMG locally (defaults to host architecture, e.g. arm64 on Apple Silicon).

Options:
  --arch <arm64|x64>          Target architecture (default: host arch)
  --proxy <url>               HTTP/HTTPS proxy for Geo downloads
  --meow-source-dir <dir>     Local Meow-rs Git repository for pinned core checkout
  --toolchain <name>          Rustup toolchain for desktop build (default: pinned official Rust in target/desktop-package; e.g. ohm reuses target/desktop)
  --signing-identity <id>     macOS codesign identity (default: MACOS_SIGNING_IDENTITY or ad-hoc '-')
  --target-dir <dir>          Override Cargo target directory (default: target/desktop-package, or target/desktop for ohm)
  --clean-target              Remove the packaging target directory (must be inside target/) after DMG creation
  --only-meow                 Build or reuse only the verified Meow core in bundle/macos-<arch>/resources
  --skip-resources            Reuse existing bundle/macos-<arch>/resources without rebuilding Meow or Geo
  --skip-installer            Build release binaries without creating DMG
  --dry-run                   Print planned steps and output paths without modifying disk
  --no-install-toolchain      Do not auto-install missing pinned Rust toolchain or cross target
  -h, --help                  Show this help message
EOF
}

arch=''
proxy=''
meow_source_dir=''
toolchain=''
signing_identity=''
target_dir=''
clean_target=0
only_meow=0
skip_resources=0
skip_installer=0
dry_run=0
no_install_toolchain=0

require_value() {
  if [[ $# -lt 2 || -z "${2}" ]]; then
    echo "Error: option $1 requires a non-empty value." >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      require_value "$@"
      arch=$2
      shift 2
      ;;
    --arch=*)
      arch=${1#*=}
      [[ -n "$arch" ]] || { echo "Error: --arch requires a value." >&2; exit 2; }
      shift
      ;;
    --proxy)
      require_value "$@"
      proxy=$2
      shift 2
      ;;
    --proxy=*)
      proxy=${1#*=}
      [[ -n "$proxy" ]] || { echo "Error: --proxy requires a value." >&2; exit 2; }
      shift
      ;;
    --meow-source-dir)
      require_value "$@"
      meow_source_dir=$2
      shift 2
      ;;
    --meow-source-dir=*)
      meow_source_dir=${1#*=}
      [[ -n "$meow_source_dir" ]] || { echo "Error: --meow-source-dir requires a value." >&2; exit 2; }
      shift
      ;;
    --toolchain)
      require_value "$@"
      toolchain=$2
      shift 2
      ;;
    --toolchain=*)
      toolchain=${1#*=}
      [[ -n "$toolchain" ]] || { echo "Error: --toolchain requires a value." >&2; exit 2; }
      shift
      ;;
    --signing-identity)
      require_value "$@"
      signing_identity=$2
      shift 2
      ;;
    --signing-identity=*)
      signing_identity=${1#*=}
      [[ -n "$signing_identity" ]] || { echo "Error: --signing-identity requires a value." >&2; exit 2; }
      shift
      ;;
    --target-dir)
      require_value "$@"
      target_dir=$2
      shift 2
      ;;
    --target-dir=*)
      target_dir=${1#*=}
      [[ -n "$target_dir" ]] || { echo "Error: --target-dir requires a value." >&2; exit 2; }
      shift
      ;;
    --clean-target)
      clean_target=1
      shift
      ;;
    --only-meow)
      only_meow=1
      shift
      ;;
    --skip-resources)
      skip_resources=1
      shift
      ;;
    --skip-installer)
      skip_installer=1
      shift
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    --no-install-toolchain)
      no_install_toolchain=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: scripts/build-mac.sh must be run on macOS." >&2
  exit 1
fi

for dir in /opt/homebrew/bin /usr/local/bin; do
  if [[ -d "$dir" && ":$PATH:" != *":$dir:"* ]]; then
    PATH="$PATH:$dir"
  fi
done
export PATH

raw_machine=$(uname -m | tr '[:upper:]' '[:lower:]')
case "$raw_machine" in
  arm64|aarch64) host_arch='arm64' ;;
  x86_64|amd64|x64) host_arch='x64' ;;
  *)
    echo "Error: unsupported macOS host architecture: $raw_machine" >&2
    exit 1
    ;;
esac

if [[ -z "$arch" ]]; then
  arch=$host_arch
fi

case "$arch" in
  arm64|x64) ;;
  *)
    echo "Error: --arch must be 'arm64' or 'x64' (got '$arch')." >&2
    exit 2
    ;;
esac

target_triple_for() {
  case "$1" in
    arm64) printf '%s\n' 'aarch64-apple-darwin' ;;
    x64) printf '%s\n' 'x86_64-apple-darwin' ;;
  esac
}

find_python() {
  local candidate=''
  local resolved=''
  local candidates=()
  if [[ -n "${PYTHON:-}" ]]; then
    candidates+=("$PYTHON")
  fi
  if resolved=$(command -v python3 2>/dev/null); then
    candidates+=("$resolved")
  fi
  candidates+=('/opt/homebrew/bin/python3' '/usr/local/bin/python3')

  for candidate in "${candidates[@]}"; do
    if [[ -n "$candidate" ]] && command -v "$candidate" >/dev/null 2>&1; then
      if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
        printf '%s\n' "$candidate"
        return 0
      fi
    fi
  done
  return 1
}

if ! PYTHON_BIN=$(find_python); then
  echo "Error: Python 3.11+ is required to run scripts/macos_package.py (macOS /usr/bin/python3 is too old)." >&2
  echo "Install Python 3.11+ (e.g. 'brew install python') or set PYTHON=/path/to/python3." >&2
  exit 1
fi

if [[ "$dry_run" -eq 0 ]]; then
  if ! command -v rustup >/dev/null 2>&1; then
    echo "Error: rustup is required to build Peko on macOS." >&2
    exit 1
  fi

  rust_version=$("$PYTHON_BIN" -X utf8 -c "import sys; sys.path.insert(0, sys.argv[1]); import build_inputs; print(build_inputs.tool_versions()['rust'])" "$SCRIPTS_DIR")
  if [[ -z "$rust_version" ]]; then
    echo "Error: failed to read pinned Rust version from scripts/build_inputs.py." >&2
    exit 1
  fi

  host_target=$(target_triple_for "$host_arch")
  target_triple=$(target_triple_for "$arch")
  pinned_toolchain="${rust_version}-${host_target}"
  active_toolchain=${toolchain:-$pinned_toolchain}
  if [[ "$only_meow" -eq 1 ]]; then
    active_toolchain=$pinned_toolchain
  fi

  if [[ "$no_install_toolchain" -eq 0 ]]; then
    if [[ "$only_meow" -eq 1 || -z "$toolchain" || "$skip_resources" -eq 0 ]]; then
      if ! rustup which --toolchain "$pinned_toolchain" rustc >/dev/null 2>&1; then
        echo "Installing pinned Rust toolchain $pinned_toolchain..."
        rustup toolchain install "$pinned_toolchain" --profile minimal --component clippy --component rustfmt
      fi
    fi
    if [[ "$only_meow" -eq 0 && -n "$toolchain" ]]; then
      if ! rustup which --toolchain "$toolchain" rustc >/dev/null 2>&1; then
        echo "Error: Rust toolchain '$toolchain' is not installed in rustup." >&2
        exit 1
      fi
    fi
    if [[ "$arch" != "$host_arch" ]]; then
      if ! rustup target list --installed --toolchain "$active_toolchain" | grep -qx "$target_triple"; then
        echo "Adding Rust target $target_triple to toolchain $active_toolchain..."
        rustup target add --toolchain "$active_toolchain" "$target_triple"
      fi
    fi
  fi
fi

package_args=('package' '--arch' "$arch")
if [[ -n "$proxy" ]]; then
  package_args+=('--proxy' "$proxy")
fi
if [[ -n "$meow_source_dir" ]]; then
  package_args+=('--meow-source-dir' "$meow_source_dir")
fi
if [[ -n "$toolchain" ]]; then
  package_args+=('--toolchain' "$toolchain")
fi
if [[ -n "$signing_identity" ]]; then
  package_args+=('--signing-identity' "$signing_identity")
fi
if [[ -n "$target_dir" ]]; then
  package_args+=('--target-dir' "$target_dir")
fi
if [[ "$clean_target" -eq 1 ]]; then
  package_args+=('--clean-target')
fi
if [[ "$only_meow" -eq 1 ]]; then
  package_args+=('--only-meow')
fi
if [[ "$skip_resources" -eq 1 ]]; then
  package_args+=('--skip-resources')
fi
if [[ "$skip_installer" -eq 1 ]]; then
  package_args+=('--skip-installer')
fi
if [[ "$dry_run" -eq 1 ]]; then
  package_args+=('--dry-run')
fi

exec "$PYTHON_BIN" -X utf8 "$SCRIPTS_DIR/macos_package.py" "${package_args[@]}"
