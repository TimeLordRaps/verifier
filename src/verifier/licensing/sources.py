"""Find what a repository contains or depends on, for the licence check.

Agent update (Claude, 2026-12-28), not yet read by Tyler.

Read only; nothing in the repository is imported or run. Version 1 reads:

* licence files anywhere in the tree (LICENSE, LICENCE, COPYING, NOTICE and
  variants) and ``SPDX-License-Identifier`` lines near the top of text files;
* phrases in the repository's own documents that say a licence is unknown, not
  cleared, non-commercial or no-derivatives (leads for review, not verdicts);
* Python dependencies pinned in uv.lock, poetry.lock or requirements files with
  ``==`` pins, and dependencies declared in pyproject.toml that no lock pins;
* npm dependencies in package-lock.json (lockfile versions 2 and 3).
"""
from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    tomllib = None

LICENCE_NAME = re.compile(r"^(?:un)?(?:licen[cs]e|copying|notice|copyright)(?:[-_.][\w.-]*)?$", re.IGNORECASE)
SPDX_LINE = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.+\-() ]+?)\s*(?:\*/|-->|$)")
TEXT_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".go", ".c", ".h", ".cc", ".cpp",
                 ".hpp", ".java", ".kt", ".rb", ".sh", ".bash", ".toml", ".yaml", ".yml", ".json", ".md",
                 ".txt", ".rst", ".html", ".css", ".csv", ".tsv", ".r", ".jl", ".m", ".pl", ".php", ".sql"}
DOC_SUFFIXES = {".md", ".rst", ".txt", ".html"}
_LEAD = re.compile(
    r"(licen[cs]e[^.\n|]{0,60}\bUNKNOWN\b|\bnot cleared\b|\bCC[ -]BY[ -](?:NC[ -])?ND\b|\bCC[ -]BY[ -]NC\b|"
    r"\bno[ -]derivatives?\b|\bnon-?commercial\b|\bcited as facts?\b|\bno reuse licen[cs]e\b|"
    r"\ball rights reserved\b)", re.IGNORECASE)
MAX_FILE = 4 * 1024 * 1024


@dataclass
class Found:
    licence_files: list[str] = field(default_factory=list)
    spdx_lines: list[dict] = field(default_factory=list)
    leads: list[dict] = field(default_factory=list)
    python: list[dict] = field(default_factory=list)
    npm: list[dict] = field(default_factory=list)
    unresolved: list[dict] = field(default_factory=list)
    not_read: list[dict] = field(default_factory=list)


def tracked_files(root: Path) -> tuple[list[str], str]:
    """Git's tracked files when the root is a repository, else every regular file under it.

    Agent update (Claude, 2026-12-28), not yet read by Tyler: the list is read from Git's index
    file (``gitindex``), the same list as ``git ls-files``, so the check starts no process.
    Polish passes its own candidate-source census instead (``scan(root, files)``).
    """
    try:
        from verifier.licensing import gitindex

        return gitindex.tracked_paths(root), "git index"
    except (OSError, ValueError, IndexError, struct.error) as exc:
        files = [p.relative_to(root).as_posix() for p in root.rglob("*")
                 if p.is_file() and not p.is_symlink() and ".git" not in p.relative_to(root).parts]
        return sorted(files), f"filesystem walk ({type(exc).__name__}: {str(exc)[:60]})"


def _read_text(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE:
            return None
        return path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None


def _is_licence_document(name: str) -> bool:
    return bool(LICENCE_NAME.match(name)) or name.lower().endswith((".license", ".licence"))


def scan(root: Path, files: list[str] | None = None) -> tuple[Found, str]:
    """``files``: an exact file list chosen by the caller (polish passes its own source census)."""
    found = Found()
    if files is None:
        files, how = tracked_files(root)
    else:
        files, how = sorted(set(files)), "file list given by the caller"
    for rel in files:
        path = root / rel
        name = Path(rel).name
        if _is_licence_document(name):
            found.licence_files.append(rel)
            continue
        suffix = Path(rel).suffix.lower()
        if suffix not in TEXT_SUFFIXES:
            continue
        text = _read_text(path)
        if text is None:
            found.not_read.append({"path": rel, "reason": "not UTF-8 text, a link, or over 4 MiB"})
            continue
        for number, line in enumerate(text.splitlines()[:40], 1):
            m = SPDX_LINE.search(line)
            if m:
                found.spdx_lines.append({"path": rel, "line": number, "expression": m.group(1).strip()})
        if suffix in DOC_SUFFIXES:
            for number, line in enumerate(text.splitlines(), 1):
                m = _LEAD.search(line)
                if m:
                    found.leads.append({"path": rel, "line": number, "phrase": m.group(0),
                                        "text": line.strip()[:300]})
    _python(root, files, found)
    _npm(root, files, found)
    _other_ecosystems(files, found)
    _data_sources(root, files, found)
    return found, how


# Manifests of ecosystems version 1 does not read. Each one found is an UNKNOWN,
# so an uncovered ecosystem can never pass by being ignored.
OTHER_MANIFESTS = {
    "Cargo.toml": "cargo", "Cargo.lock": "cargo", "go.mod": "go", "go.sum": "go", "Gemfile": "rubygems",
    "Gemfile.lock": "rubygems", "pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
    "composer.json": "composer", "Package.swift": "swift", "pubspec.yaml": "pub", "mix.exs": "hex",
    "conanfile.txt": "conan", "conanfile.py": "conan", "vcpkg.json": "vcpkg", "yarn.lock": "npm (yarn)",
    "pnpm-lock.yaml": "npm (pnpm)", "bun.lockb": "npm (bun)", "environment.yml": "conda", "Pipfile.lock": "pypi (pipenv)",
    "DESCRIPTION": "cran", "Project.toml": "julia", "stack.yaml": "haskell", "cabal.project": "haskell",
    "deno.json": "deno", "deno.lock": "deno",
}


def _other_ecosystems(files: list[str], found: Found) -> None:
    for rel in files:
        name = Path(rel).name
        ecosystem = OTHER_MANIFESTS.get(name) or ("nuget" if name.endswith((".csproj", ".fsproj")) else None)
        if ecosystem:
            found.unresolved.append({"ecosystem": ecosystem, "declared": f"dependencies in {rel}",
                                     "declared_in": rel,
                                     "reason": f"{ecosystem} manifests are not read in version 1"})


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _python(root: Path, files: list[str], found: Found) -> None:
    pinned: dict[str, dict] = {}
    for rel in files:
        name = Path(rel).name
        if name == "uv.lock" or name == "poetry.lock":
            if tomllib is None:
                found.not_read.append({"path": rel, "reason": "TOML needs Python 3.11 or later"})
                continue
            try:
                doc = tomllib.loads((root / rel).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                found.not_read.append({"path": rel, "reason": f"unreadable lock file ({type(exc).__name__})"})
                continue
            for pkg in doc.get("package", []):
                source = pkg.get("source", {}) if isinstance(pkg.get("source"), dict) else {}
                if name == "uv.lock" and ("editable" in source or "virtual" in source or "directory" in source):
                    continue  # the project itself or a local path, not a published package
                if not pkg.get("name") or not pkg.get("version"):
                    continue
                hashes = [w.get("hash") for w in pkg.get("wheels", []) if isinstance(w, dict) and w.get("hash")]
                if isinstance(pkg.get("sdist"), dict) and pkg["sdist"].get("hash"):
                    hashes.append(pkg["sdist"]["hash"])
                for f in pkg.get("files", []) if name == "poetry.lock" else []:
                    if isinstance(f, dict) and f.get("hash"):
                        hashes.append(f["hash"])
                pinned.setdefault(_norm(pkg["name"]), {"name": pkg["name"], "version": str(pkg["version"]),
                                                      "declared_in": rel, "lock_hashes": sorted(set(hashes))})
        elif re.fullmatch(r"requirements[\w.-]*\.txt", name):
            text = _read_text(root / rel) or ""
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                if line.startswith(("git+", "http")) or " @ " in line:
                    found.unresolved.append({"ecosystem": "pypi", "declared": line, "declared_in": rel,
                                             "reason": "a VCS or URL requirement; its licence is not read"})
                    continue
                m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)", line)
                if m:
                    hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", line)
                    pinned.setdefault(_norm(m.group(1)), {"name": m.group(1), "version": m.group(2),
                                                          "declared_in": rel,
                                                          "lock_hashes": ["sha256:" + h for h in hashes]})
                else:
                    found.unresolved.append({"ecosystem": "pypi", "declared": line, "declared_in": rel,
                                             "reason": "not pinned to one exact version"})
    for rel in files:
        if Path(rel).name != "pyproject.toml" or tomllib is None:
            continue
        try:
            doc = tomllib.loads((root / rel).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            found.not_read.append({"path": rel, "reason": "unreadable pyproject.toml"})
            continue
        project = doc.get("project", {})
        declared = list(project.get("dependencies", []))
        for group, deps in (project.get("optional-dependencies") or {}).items():
            declared += [f"{d} ; extra={group}" for d in deps]
        locked = bool(pinned)
        for dep in declared:
            m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)\s*(?:;|$)", dep)
            n = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", dep)
            if n and _norm(n.group(1)) in pinned:
                continue
            if m:
                pinned[_norm(m.group(1))] = {"name": m.group(1), "version": m.group(2), "declared_in": rel,
                                             "lock_hashes": []}
            elif n:
                found.unresolved.append({"ecosystem": "pypi", "declared": dep, "declared_in": rel,
                                         "reason": "declared but not pinned by any lock or requirements file"})
        if declared and not locked:
            found.unresolved.append({"ecosystem": "pypi", "declared": f"transitive dependencies of {rel}",
                                     "declared_in": rel,
                                     "reason": "no lock file, so dependencies of dependencies are not known"})
    found.python = sorted(pinned.values(), key=lambda r: _norm(r["name"]))


def _npm(root: Path, files: list[str], found: Found) -> None:
    for rel in files:
        if Path(rel).name != "package-lock.json":
            continue
        try:
            doc = json.loads((root / rel).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            found.not_read.append({"path": rel, "reason": "unreadable package-lock.json"})
            continue
        packages = doc.get("packages")
        if doc.get("lockfileVersion") not in (2, 3) or not isinstance(packages, dict):
            found.not_read.append({"path": rel, "reason": "only lockfile versions 2 and 3 are read"})
            continue
        for key, pkg in packages.items():
            if not key or not isinstance(pkg, dict) or pkg.get("link"):
                continue
            name = pkg.get("name") or key.rsplit("node_modules/", 1)[-1]
            found.npm.append({"name": name, "version": pkg.get("version"), "declared_in": rel,
                              "resolved": pkg.get("resolved"), "integrity": pkg.get("integrity"),
                              "registry_claim": pkg.get("license"), "dev": bool(pkg.get("dev"))})
    for rel in files:
        if Path(rel).name == "package.json" and not any(
                (Path(rel).parent / "package-lock.json").as_posix().lstrip("./") == f for f in files):
            text = _read_text(root / rel)
            try:
                doc = json.loads(text) if text else {}
            except ValueError:
                doc = {}
            for group in ("dependencies", "devDependencies", "optionalDependencies"):
                for dep, spec in (doc.get(group) or {}).items():
                    found.unresolved.append({"ecosystem": "npm", "declared": f"{dep}@{spec}", "declared_in": rel,
                                             "reason": "no package-lock.json pins it"})


_SOURCE_KEYS = {"source", "sources", "url", "urls", "citation", "doi", "reference", "references", "origin",
                "provenance", "dataset", "derived_from"}
_LICENCE_KEYS = {"license", "licence", "licenses", "licences", "license_spdx", "spdx", "rights"}


def _data_sources(root: Path, files: list[str], found: Found) -> None:
    """A data file that names where its contents came from but carries no licence field."""
    for rel in files:
        if Path(rel).suffix.lower() != ".json" or Path(rel).name in ("package.json", "package-lock.json"):
            continue
        text = _read_text(root / rel)
        if not text or not text.lstrip().startswith("{"):
            continue
        try:
            doc = json.loads(text)
        except ValueError:
            continue
        if not isinstance(doc, dict):
            continue
        keys = {str(k).lower() for k in doc}
        named = sorted(keys & _SOURCE_KEYS)
        if named and not keys & _LICENCE_KEYS:
            value = str(doc[next(k for k in doc if str(k).lower() == named[0])])[:200]
            found.leads.append({"path": rel, "line": 1, "phrase": "names an outside source with no licence field",
                                "text": f"{named[0]}: {value}"})
