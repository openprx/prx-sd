# Toolchain for the static harness binaries (design P010-H 4.2): rust 1.100.1 on Debian bookworm,
# arm64, plus the musl target and the C toolchain for the bundled C crates (zstd-sys, ring).
# Used by stage.sh only; no sample ever enters this image.
FROM docker.io/library/rust@sha256:6757e19ce30d85d3a0bcbdcbdd629812e31e1ccc6e19a996e04a30777df51a8a

RUN printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261201T000000Z bookworm main\n' \
        > /etc/apt/sources.list \
    && rm -f /etc/apt/sources.list.d/* \
    && printf 'Acquire::Retries "8";\n' > /etc/apt/apt.conf.d/80retries \
    && apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /var/cache/apt /var/log/apt /var/log/dpkg.log /var/log/alternatives.log \
        /var/cache/ldconfig/aux-cache /var/cache/debconf/*-old /var/lib/dpkg/*-old \
    && rustup target add aarch64-unknown-linux-musl
# The second rm line removes what apt, dpkg and ldconfig write with the wall-clock time of the build
# (history.log and term.log, dpkg.log, alternatives.log, the ldconfig aux-cache), as in
# freshclam.Containerfile; two builds from the same inputs then give the same image ID.

ENV CARGO_INCREMENTAL=0 \
    CARGO_TERM_COLOR=never \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_PROFILE_RELEASE_STRIP=symbols \
    CC_aarch64_unknown_linux_musl=musl-gcc
