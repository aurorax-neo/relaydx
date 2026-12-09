"""Validate a release tarball without running any of its contents."""
import shutil
import struct
import sys
import tarfile
from pathlib import Path, PurePosixPath


def verify_elf(binary, size, machine):
    header = struct.Struct("<16sHHIQQQIHHHHHH")
    phdr = struct.Struct("<IIQQQQQQ")
    ident, kind, arch, version, entry, phoff, _, _, ehsize, entsize, count, *_ = (
        header.unpack(binary.read(header.size))
    )
    if not (ident[:7] == b"\x7fELF\x02\x01\x01" and arch == machine and
            kind in (2, 3) and version == 1 and ehsize == header.size and
            entsize == phdr.size and header.size <= phoff <= size - count * entsize):
        raise ValueError("unexpected ELF header or target architecture")
    binary.seek(phoff)
    executable_entry = False
    for _ in range(count):
        segment, flags, offset, va, _, filesz, _, _ = phdr.unpack(binary.read(entsize))
        if segment == 3:  # PT_INTERP
            raise ValueError("release binary requires a dynamic interpreter")
        if segment == 1 and flags & 1 and offset + filesz <= size and va <= entry < va + filesz:
            executable_entry = True
    if not executable_entry:
        raise ValueError("ELF entry point is not in an executable load segment")


def verify(archive, target, version, output=None):
    machine = {"x86_64-unknown-linux-musl": 62, "aarch64-unknown-linux-musl": 183}[target]
    package = f"relaydx-v{version}-{target}"
    executables = {"relaydx", "install.sh", "uninstall.sh", "update.sh"}
    required = executables | {"relaydx.service", "relaydx.default", "version.txt"}
    members = {}
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            parts = PurePosixPath(member.name).parts
            if (not parts or parts[0] != package or ".." in parts or
                    not (member.isfile() or member.isdir())):
                raise ValueError(f"unexpected archive member: {member.name}")
            if len(parts) == 2 and parts[1] in required:
                name = parts[1]
                if (name in members or not member.isfile() or not member.size or
                        (name in executables and not member.mode & 0o111)):
                    raise ValueError(f"invalid package member: {name}")
                members[name] = member
        missing = required - members.keys()
        if missing:
            raise ValueError("missing " + ", ".join(sorted(missing)))
        with tar.extractfile(members["version.txt"]) as f:
            if f.read(128).strip() != version.encode() or f.read(1):
                raise ValueError("version mismatch")
        with tar.extractfile(members["relaydx"]) as binary:
            verify_elf(binary, members["relaydx"].size, machine)
            if output:
                binary.seek(0)
                with Path(output).open("wb") as dest:
                    shutil.copyfileobj(binary, dest)


if __name__ == "__main__":
    try:
        verify(*sys.argv[1:])
    except (KeyError, OSError, EOFError, ValueError, struct.error, tarfile.TarError) as exc:
        sys.exit(f"{sys.argv[1]}: {exc}")
