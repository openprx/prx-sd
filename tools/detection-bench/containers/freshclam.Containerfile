# freshclam image (design P010-H 4.2): Debian with clamav-freshclam, used only in sigs-fetch
# (network, no samples). It writes the ClamAV database into prx-bench-sigs/clamav/<date>/.
FROM docker.io/library/debian@sha256:2c7d65beae867ab7d97e2dac88cd42dc17224fe1bc8e763c350bc2ce34962a1f

RUN printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261201T000000Z bookworm main\n' \
        > /etc/apt/sources.list \
    && rm -f /etc/apt/sources.list.d/* \
    && printf 'Acquire::Retries "8";\n' > /etc/apt/apt.conf.d/80retries \
    && apt-get update \
    && apt-get install -y --no-install-recommends clamav-freshclam ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /var/cache/apt /var/log/apt /var/log/dpkg.log /var/log/alternatives.log \
        /var/cache/ldconfig/aux-cache /var/cache/debconf/*-old /var/lib/dpkg/*-old
# The last line removes what apt, dpkg and ldconfig write with the wall-clock time of the build
# (history.log and term.log, dpkg.log, alternatives.log, the ldconfig aux-cache with directory
# mtimes), which is what made two builds of this image from the same inputs differ in ID.
COPY bin/BUILDINFO.json /BUILDINFO.json
USER 10001:10001
ENTRYPOINT []
