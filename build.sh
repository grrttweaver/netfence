#!/usr/bin/env bash
# Build Netfence for a platform, from any of them. Needs Docker and nothing else.
set -euo pipefail
cd "$(dirname "$0")"

usage() {
  cat <<'END'
Usage: ./build.sh <platform>...

  windows   dist/Netfence.exe           the window, for 64-bit Windows
  linux     dist/linux/netfence-gui     the window, for 64-bit Intel and AMD
            dist/linux/netfence         the daemon and command line, also for WSL and servers
  mac       dist/Netfence-mac.zip       Netfence.app, for Apple and Intel processors
  all       all of them
END
}

# ---- Outside: check the platforms, then run this script again in a container ----------------------

if [ "${NETFENCE_BUILD:-}" != inside ]; then
  platforms=()
  [ $# -gt 0 ] || { usage >&2; exit 2; }
  for platform in "$@"; do
    case "$platform" in
      windows | linux | mac) platforms+=("$platform") ;;
      macos) platforms+=(mac) ;;
      all) platforms=(windows linux mac) ;;
      -h | --help | help) usage; exit 0 ;;
      *) echo "Unknown platform \"$platform\"." >&2; usage >&2; exit 2 ;;
    esac
  done
  docker info >/dev/null 2>&1 || { echo "Docker is not running, or not installed." >&2; exit 1; }
  # Git Bash would turn the paths for the container into Windows paths.
  export MSYS_NO_PATHCONV=1
  here="$(pwd -W 2>/dev/null || pwd)"
  echo "Preparing the toolchain (takes some minutes the first time)"
  docker build -q --platform linux/amd64 -t netfence-build - <packaging/Dockerfile >/dev/null
  # The volume keeps what was compiled, so the next time is quick.
  exec docker run --rm --platform linux/amd64 -v "$here:/src" -v netfence-build:/build -w /src \
    -e NETFENCE_BUILD=inside netfence-build bash build.sh "${platforms[@]}"
fi

# ---- Inside the container -------------------------------------------------------------------------

export CARGO_HOME=/build/cargo CARGO_TARGET_DIR=/build/target CARGO_PROFILE_RELEASE_STRIP=true
compile() { cargo build --release --locked --target "$@"; }

build_windows() {
  compile x86_64-pc-windows-gnu -p netfence-gui
  cp "$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release/netfence-gui.exe" dist/Netfence.exe
  echo "Built dist/Netfence.exe"
}

build_linux() {
  compile x86_64-unknown-linux-gnu -p netfence-gui -p netfence
  mkdir -p dist/linux
  cp "$CARGO_TARGET_DIR"/x86_64-unknown-linux-gnu/release/{netfence-gui,netfence} dist/linux/
  echo "Built dist/linux/netfence-gui and dist/linux/netfence"
}

build_mac() (
  export SDKROOT=/build/mac-sdk MACOSX_DEPLOYMENT_TARGET=11.0
  # CoreServices has UCKeyTranslate, which winit expects to get through another framework.
  export RUSTFLAGS="-Clinker=rust-lld -Clinker-flavor=ld64.lld -Clink-arg=-framework -Clink-arg=CoreServices"
  python3 packaging/mac/bundle.py sdk packaging/mac/symbols.txt "$SDKROOT"
  programs=()
  for target in aarch64-apple-darwin x86_64-apple-darwin; do
    compile "$target" -p netfence-gui
    programs+=("$CARGO_TARGET_DIR/$target/release/netfence-gui")
  done
  version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)"
  python3 packaging/mac/bundle.py app /build "$version" "${programs[@]}"
  python3 packaging/mac/bundle.py zip /build/Netfence.app dist/Netfence-mac.zip
  echo "Built dist/Netfence-mac.zip"
)

mkdir -p dist
for platform in "$@"; do "build_$platform"; done
# On Linux the files would belong to root otherwise.
chown -R --reference=build.sh dist
