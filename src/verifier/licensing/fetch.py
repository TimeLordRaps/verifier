"""Read the licence text shipped with one exact published package version.

Agent update (Claude, 2026-12-28), not yet read by Tyler.

PyPI: the version's JSON record names its files and their SHA-256. One wheel (or
the sdist when there is no wheel) is downloaded, its digest is checked against
PyPI's and, when the lock recorded hashes, against the lock's; the licence files
inside it are read. npm: the lock's tarball is downloaded and checked against the
lock's integrity value. Downloaded archives are read in memory and never run or
unpacked to disk. A failed download, a digest mismatch or an archive with no
licence file leaves the licence UNKNOWN.

With a ``store`` (``verifier.licensing.store.Store``) the registry record and the
archive are kept locally after the first read, and ``offline=True`` reads only from
the store: the archive is checked against its digest again, so a run without the
network decides from the same bytes as the run that downloaded them.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import tarfile
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath

MAX_ARCHIVE = 64 * 1024 * 1024
MAX_LICENCE = 1024 * 1024
TIMEOUT = 60
_LICENCE_FILE = re.compile(r"^(?:un)?(?:licen[cs]e|copying|notice|copyright)(?:[-_.][\w.-]*)?$", re.IGNORECASE)
USER_AGENT = "vstd-licensing/1"


class FetchError(RuntimeError):
    pass


@dataclass
class Artifact:
    url: str
    filename: str
    sha256: str
    registry_claim: dict
    licence_texts: dict[str, bytes] = field(default_factory=dict)


def _get(url: str, limit: int) -> bytes:
    if not url.startswith("https://"):
        raise FetchError("only https downloads are made")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = resp.read(limit + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise FetchError(f"download failed ({type(exc).__name__})") from exc
    if len(data) > limit:
        raise FetchError("archive larger than the read limit")
    return data


def _licence_members(names: list[str], wheel: bool) -> list[str]:
    picked = []
    for name in names:
        parts = PurePosixPath(name).parts
        if wheel:
            # PEP 639 puts licence files under .dist-info/licenses/; older wheels at .dist-info/ top level.
            if len(parts) >= 2 and parts[0].endswith(".dist-info") and (
                    parts[1] == "licenses" or (len(parts) == 2 and _LICENCE_FILE.match(parts[1]))):
                if len(parts) > 2 or _LICENCE_FILE.match(parts[-1]):
                    picked.append(name)
        else:
            # sdist and npm tarballs: licence files in the top folder of the archive.
            if len(parts) == 2 and _LICENCE_FILE.match(parts[1]):
                picked.append(name)
    return sorted(picked)


def _record(ecosystem: str, name: str, version: str, url: str, store, offline: bool) -> bytes:
    if store is not None:
        kept = store.get_record(ecosystem, name, version)
        if kept is not None:
            return kept
    if offline:
        raise FetchError("offline: the registry record is not in the local store")
    data = _get(url, 8 * 1024 * 1024)
    if store is not None:
        store.put_record(ecosystem, name, version, data)
    return data


def _archive(url: str, sha256_hex: str | None, store, offline: bool) -> bytes:
    if store is not None and sha256_hex:
        kept = store.get_archive(sha256_hex)
        if kept is not None:
            return kept
    if offline:
        raise FetchError("offline: the archive is not in the local store")
    data = _get(url, MAX_ARCHIVE)
    if store is not None:
        store.put_archive(data)
    return data


def pypi_artifact(name: str, version: str, lock_hashes: list[str], *, store=None,
                  offline: bool = False) -> Artifact:
    raw_record = _record("pypi", name, version, f"https://pypi.org/pypi/{name}/{version}/json", store, offline)
    record = json.loads(raw_record)
    info = record.get("info") or {}
    claim = {"license_expression": info.get("license_expression"), "license": (info.get("license") or "")[:500],
             "classifiers": [c for c in info.get("classifiers") or [] if c.startswith("License ::")]}
    files = record.get("urls") or []
    wheels = [f for f in files if f.get("packagetype") == "bdist_wheel"]
    sdists = [f for f in files if f.get("packagetype") == "sdist"]
    chosen = (sorted(wheels, key=lambda f: f.get("size") or 0) or sdists)[:1]
    if not chosen:
        raise FetchError("PyPI lists no file for this version")
    entry = chosen[0]
    digest = "sha256:" + entry["digests"]["sha256"]
    if lock_hashes and not any(h == digest for h in lock_hashes):
        # The lock pins other files of the same version; check the chosen file against PyPI only,
        # and say so (a lock that pins no file PyPI serves is itself a finding).
        claim["lock_hash_note"] = "the lock records other files of this version; checked against PyPI's digest"
    raw = _archive(entry["url"], entry["digests"]["sha256"], store, offline)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
        raise FetchError("downloaded file does not match PyPI's SHA-256")
    art = Artifact(entry["url"], entry["filename"], digest, claim)
    art.registry_claim["record_sha256"] = "sha256:" + hashlib.sha256(raw_record).hexdigest()
    if entry["filename"].endswith(".whl"):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for member in _licence_members(z.namelist(), wheel=True):
                info_m = z.getinfo(member)
                if info_m.file_size <= MAX_LICENCE:
                    art.licence_texts[member] = z.read(member)
    else:
        mode = "r:gz" if entry["filename"].endswith((".tar.gz", ".tgz")) else "r:*"
        with tarfile.open(fileobj=io.BytesIO(raw), mode=mode) as t:
            members = {m.name: m for m in t.getmembers() if m.isfile()}
            for member in _licence_members(list(members), wheel=False):
                if members[member].size <= MAX_LICENCE:
                    art.licence_texts[member] = t.extractfile(members[member]).read()
    return art


def _integrity_key(integrity: str) -> str:
    """A file-name-safe key for an npm integrity value (it names the archive in the store)."""
    return hashlib.sha256(integrity.encode()).hexdigest()


def npm_artifact(name: str, version: str, resolved: str | None, integrity: str | None, *, store=None,
                 offline: bool = False) -> Artifact:
    if not resolved or not integrity or "-" not in integrity:
        raise FetchError("the lock gives no tarball address and integrity value")
    algo, _, b64 = integrity.partition("-")
    if algo not in {"sha512", "sha384", "sha256"}:
        raise FetchError("unsupported integrity algorithm")
    kept_key = store.get_record("npm-integrity", "sha", _integrity_key(integrity)) if store is not None else None
    raw = _archive(resolved, kept_key.decode() if kept_key else None, store, offline)
    if store is not None and kept_key is None:
        store.put_record("npm-integrity", "sha", _integrity_key(integrity),
                         hashlib.sha256(raw).hexdigest().encode())
    if base64.b64encode(hashlib.new(algo, raw).digest()).decode() != b64:
        raise FetchError("downloaded tarball does not match the lock's integrity value")
    art = Artifact(resolved, resolved.rsplit("/", 1)[-1], "sha256:" + hashlib.sha256(raw).hexdigest(), {})
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as t:
        members = {m.name: m for m in t.getmembers() if m.isfile()}
        for member in _licence_members(list(members), wheel=False):
            if members[member].size <= MAX_LICENCE:
                art.licence_texts[member] = t.extractfile(members[member]).read()
        pj = members.get("package/package.json")
        if pj is not None and pj.size <= MAX_LICENCE:
            try:
                art.registry_claim = {"license": json.loads(t.extractfile(pj).read()).get("license")}
            except ValueError:
                art.registry_claim = {"license": None, "note": "package.json unreadable"}
    return art
