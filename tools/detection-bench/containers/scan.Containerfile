# Minimal scan image (design P010-H 4.2, F1): clamscan with exactly the shared libraries ldd lists, on a
# distroless glibc base. sd and prx-bench-scan come from prx-bench-bin at run time. The final image has
# no sh, bash, dash, perl, python3, awk, busybox, tar, gzip, unzip or 7z (check-image-files.sh).
# Build with --timestamp 0:
#   podman build --platform linux/arm64 --timestamp 0 -f scan.Containerfile -t localhost/prx-bench-scan .
FROM docker.io/library/debian@sha256:2c7d65beae867ab7d97e2dac88cd42dc17224fe1bc8e763c350bc2ce34962a1f AS clam

RUN printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261201T000000Z bookworm main\n' \
        > /etc/apt/sources.list \
    && rm -f /etc/apt/sources.list.d/* \
    && printf 'Acquire::Retries "8";\n' > /etc/apt/apt.conf.d/80retries \
    && apt-get update \
    && apt-get install -y --no-install-recommends clamav \
    && rm -rf /var/lib/apt/lists/*

# Collect clamscan and the libraries it links, resolved, at their own paths.
RUN set -eu; mkdir -p /stage/usr/bin; cp /usr/bin/clamscan /stage/usr/bin/clamscan; \
    for lib in $(ldd /usr/bin/clamscan | sed -n 's/.*=> \(\/[^ ]*\) .*/\1/p; s/^[[:space:]]*\(\/[^ ]*\) .*/\1/p'); do \
        mkdir -p "/stage$(dirname "$lib")"; cp -L "$lib" "/stage$lib"; \
    done

FROM gcr.io/distroless/cc-debian12@sha256:4bed9c8eff0e70bf6547aa04a3b1ea5bba63fb910707b3f94f45556edc2a9238
COPY --from=clam /stage/ /
COPY bin/BUILDINFO.json /BUILDINFO.json
USER 10001:10001
ENTRYPOINT []
