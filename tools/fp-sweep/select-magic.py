"""Read NUL-separated file paths on stdin; print `path<TAB>sha256<TAB>kind` for
Mach-O (including fat) and ELF files, sorted by path. Used by run-sweep.sh."""
import hashlib
import sys

MACHO = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
FAT = {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}


def kind_of(head):
    magic = head[:4]
    if magic == b"\x7fELF":
        return "elf"
    if magic in MACHO:
        return "macho"
    if magic in FAT and len(head) >= 8:
        # A Java class file shares the 0xcafebabe magic; a fat header holds a
        # small architecture count where the class file holds a version >= 45.
        count = int.from_bytes(head[4:8], "big" if magic == b"\xca\xfe\xba\xbe" else "little")
        if 0 < count < 20:
            return "macho"
    return None


def main():
    want = sys.argv[1]
    rows = []
    for raw in sys.stdin.buffer.read().split(b"\0"):
        if not raw:
            continue
        try:
            path = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if "\t" in path or "\n" in path:
            continue
        try:
            with open(path, "rb") as fh:
                head = fh.read(8)
                kind = kind_of(head)
                if kind is None or (want != "all" and kind != want):
                    continue
                digest = hashlib.sha256(head)
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(chunk)
        except OSError:
            continue
        rows.append((path, digest.hexdigest(), kind))
    rows.sort()
    out = sys.stdout
    for path, sha, kind in rows:
        out.write(f"{path}\t{sha}\t{kind}\n")


main()
