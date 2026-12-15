# The toolchain for build.sh. Ubuntu 22.04 is old on purpose: what is built here also runs on older Linux systems.
FROM ubuntu:22.04
COPY --from=rust:1-slim-bookworm /usr/local/cargo /usr/local/cargo
COPY --from=rust:1-slim-bookworm /usr/local/rustup /usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates gcc libc6-dev gcc-mingw-w64-x86-64 python3 \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-pc-windows-gnu x86_64-apple-darwin aarch64-apple-darwin
# Signs programs for the Mac.
RUN cargo install --locked apple-codesign --root /usr/local && rm -rf /usr/local/cargo/registry
