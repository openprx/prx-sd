#!/usr/bin/env bash
# Stages the static harness binaries for the image builds (design P010-H 4.2).
#
#   tools/detection-bench/containers/stage.sh --commit <40 hex> --connection prx-bench
#
# 1. Builds the toolchain image from build.Containerfile (pinned rust base, musl target).
# 2. Streams `git archive <commit>` of this repository into a fresh container: the build sees a source
#    copy only, never the host working tree or its target/ directory.
# 3. Builds prx-bench-fetch, prx-bench-scan and prx-bench-tool for aarch64-unknown-linux-musl, static,
#    with fixed paths (--remap-path-prefix), no debug info, stripped symbols and no incremental state, so
#    the same commit and toolchain give the same bytes.
# 4. Copies the binaries out with `podman cp` (no tar extraction on the host), writes BUILDINFO.json and
#    fills the git-ignored containers/bin/.
#
# The runner then builds the images from this directory with `podman build --timestamp 0`.
# Output is status lines only. The container and the toolchain image tag it creates are removed at the end.
set -euo pipefail

die() {
	printf 'stage=fail reason=%s\n' "$1" >&2
	exit 1
}

# Every argument is a plain token: no shell metacharacters, spaces or control characters.
for a in "$@"; do
	[[ $a =~ ^[A-Za-z0-9._/=:@-]{1,128}$ ]] || die "argument_format"
done

commit="" connection=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--commit)
		[ "$#" -ge 2 ] || die "usage"
		commit="$2"
		shift 2
		;;
	--connection)
		[ "$#" -ge 2 ] || die "usage"
		connection="$2"
		shift 2
		;;
	*) die "option_not_accepted" ;;
	esac
done
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "commit_format"
# The build runs only in the harness VM. Without --connection podman would use its default connection,
# the shared podman-machine-default (host mounts, other products' containers), so the option is
# required and only the harness connection is accepted. There is no fallback.
[ -n "$connection" ] || die "connection_required"
[ "$connection" = "prx-bench" ] || die "connection_not_allowed"

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
case "$here" in */tools/detection-bench/containers) ;; *) die "script_location" ;; esac
command -v podman >/dev/null || die "podman_missing"
command -v git >/dev/null || die "git_missing"
git -C "$repo" cat-file -e "$commit^{commit}" 2>/dev/null || die "commit_unknown"

pm() {
	podman --ssh=native --connection "$connection" "$@"
}

tag="localhost/prx-bench-build:stage-$commit"
name="prx-bench-stage-$commit"
epoch="$(git -C "$repo" show -s --format=%ct "$commit")"
[[ $epoch =~ ^[0-9]+$ ]] || die "commit_time"

cleanup() {
	pm rm -f "$name" >/dev/null 2>&1 || true
	pm rmi -f "$tag" >/dev/null 2>&1 || true
}
trap cleanup EXIT

pm build --platform linux/arm64 --file "$here/build.Containerfile" --tag "$tag" "$here" </dev/null >/dev/null ||
	die "toolchain_image"
printf 'stage=toolchain_image_built\n'

bins=(prx-bench-fetch prx-bench-scan prx-bench-tool)
target="aarch64-unknown-linux-musl"
# shellcheck disable=SC2016 # expanded inside the container
build_script='set -eu
mkdir -p /build/src
tar -x -C /build/src
cd /build/src
export SOURCE_DATE_EPOCH="$EPOCH"
export RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=/build/src=/src --remap-path-prefix=$CARGO_HOME=/cargo"
cargo build --locked --release --target "$TARGET" -p detection-bench-fetch -p detection-bench-scan -p detection-bench-tool
mkdir -p /build/out
for b in prx-bench-fetch prx-bench-scan prx-bench-tool; do cp "target/$TARGET/release/$b" /build/out/; done
rustc --version > /build/out/rustc-version'

pm rm -f "$name" >/dev/null 2>&1 || true
git -C "$repo" archive --format=tar "$commit" |
	pm run -i --name "$name" --platform linux/arm64 --network=private \
		-e "EPOCH=$epoch" -e "TARGET=$target" \
		-e CARGO_PROFILE_RELEASE_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 \
		"$tag" sh -c "$build_script" >/dev/null 2>&1 || die "build"
printf 'stage=binaries_built\n'

out="$here/bin"
rm -rf "$out"
mkdir -p "$out"
for b in "${bins[@]}"; do
	pm cp "$name:/build/out/$b" "$out/$b" >/dev/null || die "copy_$b"
	chmod 0755 "$out/$b"
done
pm cp "$name:/build/out/rustc-version" "$out/.rustc-version" >/dev/null || die "copy_rustc_version"
rustc_version="$(tr -cd 'A-Za-z0-9 .()-' <"$out/.rustc-version")"
rm -f "$out/.rustc-version"

base="$(sed -n 's/^FROM \([^ ]*\).*/\1/p' "$here/build.Containerfile" | head -1)"
{
	printf '{\n'
	printf '  "schema": "prx-bench-buildinfo/1",\n'
	printf '  "commit": "%s",\n' "$commit"
	printf '  "source_date_epoch": %s,\n' "$epoch"
	printf '  "toolchain_base": "%s",\n' "$base"
	printf '  "rustc": "%s",\n' "$rustc_version"
	printf '  "target": "%s",\n' "$target"
	printf '  "binaries": {\n'
	i=0
	for b in "${bins[@]}"; do
		i=$((i + 1))
		h="$(shasum -a 256 "$out/$b" | awk '{print $1}')"
		[[ $h =~ ^[0-9a-f]{64}$ ]] || die "hash_$b"
		sep=","
		[ "$i" -eq "${#bins[@]}" ] && sep=""
		printf '    "%s": "%s"%s\n' "$b" "$h" "$sep"
		printf 'stage=binary name=%s sha256=%s\n' "$b" "$h" >&2
	done
	printf '  }\n'
	printf '}\n'
} >"$out/BUILDINFO.json"
printf 'stage=done commit=%s dir=containers/bin\n' "$commit"
