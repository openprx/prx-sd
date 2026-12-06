# Fat clean image, Debian bookworm (design P010-H 4.2, 5.2, profile clean-build). Built by
# ops/bench/clean-build.sh with network for package installation only. Then the clean-snapshot step runs
#   prx-bench-tool snapshot-rootfs --image-ref fat-debian@sha256:<image digest>
# in it with --network=none and writes a tar of this file system into prx-corpus-clean.
# Packages come from a dated snapshot mirror; the list is the top of popcon plus common runtimes.
FROM docker.io/library/debian@sha256:2c7d65beae867ab7d97e2dac88cd42dc17224fe1bc8e763c350bc2ce34962a1f

RUN printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261201T000000Z bookworm main\n' \
        > /etc/apt/sources.list \
    && rm -f /etc/apt/sources.list.d/* \
    && printf 'Acquire::Retries "8";\n' > /etc/apt/apt.conf.d/80retries \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        bash coreutils util-linux procps iproute2 iputils-ping curl wget ca-certificates openssl openssh-client \
        gnupg git less vim-tiny nano file findutils grep sed gawk tar gzip bzip2 xz-utils zstd unzip zip \
        python3 python3-minimal perl libperl5.36 nodejs npm openjdk-17-jre-headless ruby \
        libc6 libstdc++6 libssl3 libsqlite3-0 sqlite3 libxml2 libcurl4 zlib1g \
        systemd systemd-sysv dbus sudo cron rsyslog logrotate man-db manpages \
        build-essential make cmake pkg-config gdb strace lsof tcpdump rsync \
        libgtk-3-0 libx11-6 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

COPY bin/prx-bench-tool /usr/local/bin/prx-bench-tool
COPY bin/BUILDINFO.json /BUILDINFO.json
ENTRYPOINT []
