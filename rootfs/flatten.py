import os
import posixpath
import sys
import tarfile


def main(target):
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as source, tarfile.open(target, "w:gz", compresslevel=6) as out:
        for member in source:
            if member.ischr() or member.isblk() or member.isfifo():
                continue
            if member.islnk():
                base = posixpath.dirname(member.name) or "."
                member.type = tarfile.SYMTYPE
                member.linkname = posixpath.relpath(member.linkname, base)
                member.size = 0
                out.addfile(member)
                continue
            if member.isfile():
                out.addfile(member, source.extractfile(member))
                continue
            out.addfile(member)
    print(f"{target} {os.path.getsize(target)} bytes")


if __name__ == "__main__":
    main(sys.argv[1])
