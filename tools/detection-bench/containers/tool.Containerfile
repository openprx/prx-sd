# prx-bench-tool image (design P010-H 4.2): FROM scratch with the static binary and BUILDINFO.json only.
# No shell, no archive tool, no interpreter. Build after stage.sh, with --timestamp 0:
#   podman build --platform linux/arm64 --timestamp 0 -f tool.Containerfile -t localhost/prx-bench-tool .
FROM scratch
COPY bin/prx-bench-tool /usr/local/bin/prx-bench-tool
COPY bin/BUILDINFO.json /BUILDINFO.json
ENV PATH=/usr/local/bin
USER 10001:10001
ENTRYPOINT []
