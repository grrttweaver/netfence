#!/usr/bin/env bash
# Build netfence and run the end-to-end tests in a disposable privileged container.
# Nothing is installed on this machine and its own containers are not touched.
set -euo pipefail
cd "$(dirname "$0")/.."
target="${CARGO_TARGET_DIR:-$HOME/.cache/netfence-target}"
./dev.sh build --release -p netfence -p netfence-gui
docker build -q -t netfence-test tests >/dev/null
mkdir -p "$target/e2e"
docker image inspect alpine:latest >/dev/null 2>&1 || docker pull -q alpine:latest
docker save alpine:latest -o "$target/e2e/images.tar"
script="${1:-enforce.sh}"; shift || true
exec docker run --rm --privileged --name "netfence-test-$$" -e NETFENCE_TEST_SANDBOX=1 \
  -v "$target/release:/opt/netfence:ro" -v "$target/e2e/images.tar:/images.tar:ro" -v "$PWD/tests:/tests" \
  -e PATH=/opt/netfence:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  netfence-test bash "/tests/$script" "$@"
