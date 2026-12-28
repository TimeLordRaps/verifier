"""A local store that lets the licence and number check run again without the network.

Agent update (Claude, 2026-12-28), not yet read by Tyler.

Three things are kept, each under a key that pins its bytes:

* registry records (``records/<ecosystem>/<name>/<version>.json``): the JSON the
  registry returned when the package was first read. The record is the registry's
  claim, retained as bytes; its SHA-256 goes into the report.
* package archives (``archives/sha256/<hex>``): kept under their SHA-256 and checked
  against it on every read, so a changed file in the store reads as missing.
* per-file number inventories (``numbers/<mechanism>/<sha256>-<suffix>.json``): the
  numbers found in one file's exact bytes by one exact version of the number reader.
  A file whose bytes are unchanged is not read again, which keeps the check
  incremental; any change to the reader's source changes ``<mechanism>`` and so
  starts a fresh inventory.

Nothing in the store decides a result by itself: archives are checked by digest, and
the number inventory is a cache of a pure function of the file's bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

ENV = "VSTD_LICENSING_STORE"
_SAFE = re.compile(r"^[A-Za-z0-9._@+-]{1,214}$")


def default_root() -> Path:
    configured = os.environ.get(ENV)
    if configured:
        return Path(configured)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "vstd" / "licensing"


def _safe(part: str) -> str:
    if not _SAFE.match(part) or part in {".", ".."}:
        raise ValueError("store key part is not a plain name")
    return part


class Store:
    def __init__(self, root: str | Path | None = None):
        self.root = Path(root) if root is not None else default_root()

    def _write(self, path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    # registry records -------------------------------------------------------------
    def _record_path(self, ecosystem: str, name: str, version: str) -> Path:
        scoped = name.replace("/", "__")
        return self.root / "records" / _safe(ecosystem) / _safe(scoped) / (_safe(version) + ".json")

    def get_record(self, ecosystem: str, name: str, version: str) -> bytes | None:
        try:
            return self._record_path(ecosystem, name, version).read_bytes()
        except (OSError, ValueError):
            return None

    def put_record(self, ecosystem: str, name: str, version: str, data: bytes) -> None:
        self._write(self._record_path(ecosystem, name, version), data)

    # archives ---------------------------------------------------------------------
    def _archive_path(self, sha256_hex: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha256_hex):
            raise ValueError("archive key is not a SHA-256")
        return self.root / "archives" / "sha256" / sha256_hex

    def get_archive(self, sha256_hex: str) -> bytes | None:
        try:
            data = self._archive_path(sha256_hex).read_bytes()
        except (OSError, ValueError):
            return None
        return data if hashlib.sha256(data).hexdigest() == sha256_hex else None

    def put_archive(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        self._write(self._archive_path(digest), data)
        return digest

    # number inventories -----------------------------------------------------------
    def _numbers_path(self, mechanism: str, sha256_hex: str, suffix: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{16,64}", mechanism) or not re.fullmatch(r"[0-9a-f]{64}", sha256_hex):
            raise ValueError("number inventory key is not a digest")
        tag = re.sub(r"[^a-z0-9]", "_", suffix.lower())[:16] or "none"
        return self.root / "numbers" / mechanism / f"{sha256_hex}-{tag}.json"

    def get_numbers(self, mechanism: str, sha256_hex: str, suffix: str) -> dict | None:
        try:
            doc = json.loads(self._numbers_path(mechanism, sha256_hex, suffix).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return doc if isinstance(doc, dict) and doc.get("sha256") == sha256_hex else None

    def put_numbers(self, mechanism: str, sha256_hex: str, suffix: str, doc: dict) -> None:
        data = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self._write(self._numbers_path(mechanism, sha256_hex, suffix), data)
