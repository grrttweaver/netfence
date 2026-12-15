#!/usr/bin/env bash
# Run cargo with the build directory on the Linux filesystem (much faster than /mnt/c under WSL).
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/netfence-target}"
exec cargo "$@"
