# prx-bench-fetch image (design P010-H 4.2): FROM scratch with CA certificates and the static binary.
# No shell, git, archive tool or interpreter. Build after stage.sh, with --timestamp 0:
#   podman build --platform linux/arm64 --timestamp 0 -f fetch.Containerfile -t localhost/prx-bench-fetch .
FROM docker.io/library/rust@sha256:6757e19ce30d85d3a0bcbdcbdd629812e31e1ccc6e19a996e04a30777df51a8a AS certs

FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY bin/prx-bench-fetch /usr/local/bin/prx-bench-fetch
COPY bin/BUILDINFO.json /BUILDINFO.json
ENV PATH=/usr/local/bin SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
USER 10001:10001
ENTRYPOINT []
