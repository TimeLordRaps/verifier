"""List the files Git tracks by reading the repository's index file directly.

Agent update (Claude, 2026-12-28), not yet read by Tyler.

The licence check needs the same list as ``git ls-files`` but starts no process, so it
reads ``.git/index`` itself (index format versions 2, 3 and 4; a worktree's ``.git``
file is followed to its own index). Only entry paths are taken; anything this reader
does not understand raises ``ValueError`` and the caller falls back.
"""
from __future__ import annotations

import struct
from pathlib import Path

MAX_INDEX = 256 * 1024 * 1024


def _index_path(root: Path) -> Path:
    dotgit = root / ".git"
    if dotgit.is_dir():
        return dotgit / "index"
    if dotgit.is_file():
        line = dotgit.read_text(encoding="utf-8").strip()
        if not line.startswith("gitdir:"):
            raise ValueError("a .git file without a gitdir line")
        gitdir = Path(line[len("gitdir:"):].strip())
        if not gitdir.is_absolute():
            gitdir = (root / gitdir).resolve()
        return gitdir / "index"
    raise ValueError("not a Git work tree")


def tracked_paths(root: Path) -> list[str]:
    path = _index_path(root)
    if path.stat().st_size > MAX_INDEX:
        raise ValueError("index larger than the read limit")
    data = path.read_bytes()
    if data[:4] != b"DIRC":
        raise ValueError("not a Git index")
    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3, 4):
        raise ValueError("unsupported index version")
    pos, previous, paths = 12, b"", []
    for _ in range(count):
        start = pos
        flags = struct.unpack(">H", data[pos + 60:pos + 62])[0]
        pos += 62
        if version >= 3 and flags & 0x4000:
            extended = struct.unpack(">H", data[pos:pos + 2])[0]
            pos += 2
        else:
            extended = 0
        if version == 4:
            byte = data[pos]  # offset-encoded integer: bytes of the previous path to drop
            pos += 1
            strip = byte & 0x7F
            while byte & 0x80:
                byte = data[pos]
                pos += 1
                strip = ((strip + 1) << 7) | (byte & 0x7F)
            end = data.index(b"\0", pos)
            name = previous[:len(previous) - strip] + data[pos:end]
            pos = end + 1
        else:
            end = data.index(b"\0", pos)
            name = data[pos:end]
            pos = start + ((end - start + 8) // 8) * 8  # entries are NUL-padded to a multiple of 8
        stage = (flags >> 12) & 0x3
        skip_worktree = bool(extended & 0x4000)
        previous = name
        if stage in (0, 2) and not skip_worktree:  # one row per path, even mid-merge
            paths.append(name.decode("utf-8", "surrogateescape"))
    return sorted(set(paths))
