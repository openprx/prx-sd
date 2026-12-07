#!/usr/bin/env bash
# Checks an image's file list (design P010-H 4.2, F1).
#
#   <file list> | tools/detection-bench/containers/check-image-files.sh --image tool|fetch|scan
#
# The file list is one path per line on stdin, as `podman image mount` + `find`, or `tar -t` of a
# `podman export`, prints it (a leading "./" or "/" is ignored; directories end in "/", as `tar -t`
# prints them, and are never matched as tools). The check fails if any forbidden tool is
# present anywhere: sh, bash, dash, perl, python3, awk, busybox, tar, gzip, unzip, 7z, and for the fetch
# image also git, curl and wget. The scratch images (tool, fetch) must hold nothing beyond their allow-list.
# Output: counts and the offending base names only.
set -euo pipefail

die() {
	printf 'image_files=fail reason=%s\n' "$1" >&2
	exit 2
}

[ "$#" -eq 2 ] && [ "$1" = "--image" ] || die "usage"
image="$2"
case "$image" in tool | fetch | scan) ;; *) die "image_unknown" ;; esac

forbidden=(sh bash dash ash zsh perl python3 python awk gawk mawk busybox tar gzip gunzip zcat unzip 7z 7za)
[ "$image" = "fetch" ] && forbidden+=(git curl wget)

case "$image" in
tool) allowed=("usr/local/bin/prx-bench-tool" "BUILDINFO.json") ;;
fetch) allowed=("usr/local/bin/prx-bench-fetch" "BUILDINFO.json" "etc/ssl/certs/ca-certificates.crt") ;;
scan) allowed=() ;;
esac

total=0 bad=0 extra=0
while IFS= read -r line || [ -n "$line" ]; do
	p="${line#./}"
	p="${p#/}"
	is_dir=no
	case "$p" in */) is_dir=yes ;; esac
	p="${p%/}"
	[ -n "$p" ] || continue
	total=$((total + 1))
	base="${p##*/}"
	[ "$is_dir" = yes ] && base=""
	for f in "${forbidden[@]}"; do
		if [ "$base" = "$f" ] || [[ $base == "$f".* && $base != *.so* && $f != "sh" ]]; then
			bad=$((bad + 1))
			# Base names come from a fixed list, so printing them shows no image content.
			printf 'forbidden=%s\n' "$f"
		fi
	done
	if [ "${#allowed[@]}" -gt 0 ]; then
		ok=no
		for a in "${allowed[@]}"; do
			# The allowed files and their parent directories.
			if [ "$p" = "$a" ] || [[ $a == "$p"/* ]]; then ok=yes; fi
		done
		[ "$ok" = yes ] || extra=$((extra + 1))
	fi
done

printf 'image=%s files=%s forbidden=%s unexpected=%s\n' "$image" "$total" "$bad" "$extra"
[ "$total" -gt 0 ] || die "empty_list"
if [ "$bad" -eq 0 ] && [ "$extra" -eq 0 ]; then
	printf 'image_files=pass\n'
else
	printf 'image_files=fail\n'
	exit 1
fi
