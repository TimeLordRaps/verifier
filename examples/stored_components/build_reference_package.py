"""Terminology: JavaScript Object Notation (JSON); Verifier Standard (VSTD);
ZIP archive format (ZIP).

Capture explicitly scoped public source bytes in a nonexecuting component package.
"""

from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
from typing import Sequence
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

from verifier.interoperability import catalog as catalog_module
from verifier.interoperability import reference_catalog as reference_module
from verifier.interoperability.storage import (
    ImplementationBinding,
    MAX_PACKAGE_ITEMS,
    PackageArtifact,
    PackageDependency,
    StoredComponentPackage,
    save_component_package,
)


ROOT = Path(__file__).resolve().parents[2]
SOURCE_SUFFIXES = {".py", ".json", ".md"}
FIXED_FILES = {"pyproject.toml", "LICENSE", "NOTICE", "README.md"}
PUBLIC_REMOTES = {
    "https://github.com/TimeLordRaps/verifier.git",
    "https://github.com/TimeLordRaps/verifier",
}
SOURCE_ARCHIVE_PATH = "source-archive/exact-public-source.zip"


def _archive_compression(value: str) -> int:
    if type(value) is not str or value not in ("stored", "deflate"):
        raise ValueError("archive_compression must be plain 'stored' or 'deflate' text")
    return ZIP_STORED if value == "stored" else ZIP_DEFLATED


def _source_archive(
    captured: dict[str, bytes], archived_paths: set[str], *, archive_compression: str = "stored"
) -> bytes:
    """Bind the full inventory while retaining non-direct bytes in an inert ZIP."""
    compression = _archive_compression(archive_compression)
    output = BytesIO()
    seen_casefold: set[str] = set()
    manifest: list[dict[str, str | int]] = []
    for name, content in sorted(captured.items()):
        if name not in FIXED_FILES and not _source_path(name):
            raise ValueError("source archive contains a path outside the public inventory")
        PackageArtifact(name, "text/plain", b"")  # Check portable stored paths.
        if name.casefold() in seen_casefold:
            raise ValueError("source archive contains case-colliding paths")
        seen_casefold.add(name.casefold())
        manifest.append({"path": name, "size_bytes": len(content),
                         "sha256": hashlib.sha256(content).hexdigest(),
                         "location": "ARCHIVE" if name in archived_paths else "DIRECT"})
    if not archived_paths or not archived_paths <= captured.keys():
        raise ValueError("source archive requires a nonempty captured remainder")
    manifest_bytes = json.dumps(
        {"schema_version": "verifier-reference-source-archive-1", "files": manifest},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    with ZipFile(output, "w", compression=compression, allowZip64=False) as archive:
        for name, content in [("source-inventory.json", manifest_bytes),
                              *((path, captured[path]) for path in sorted(archived_paths))]:
            entry = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = compression
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            if compression == ZIP_DEFLATED:
                archive.writestr(entry, content, compresslevel=6)
            else:
                archive.writestr(entry, content)
    return output.getvalue()


def _direct_source_paths(captured: dict[str, bytes], registry: object) -> set[str]:
    """Keep public contracts and declared entrypoints directly addressable."""
    direct = set(FIXED_FILES)
    direct.update(
        name for name in captured
        if name.startswith("src/verifier/") and (
            name.endswith((".json", ".md"))
            or (name.startswith("src/verifier/domains/")
                and name.count("/") == 3 and name.endswith(".py"))
        )
    )
    for component in registry.components:
        module_name = component.implementation_ref.split(":", 1)[0]
        module_path = "src/" + module_name.replace(".", "/")
        candidates = (module_path + ".py", module_path + "/__init__.py")
        selected = next((name for name in candidates if name in captured), None)
        if selected is None:
            raise ValueError("a reference component has no retained implementation module")
        direct.add(selected)
    return direct


def _git(root: Path, *arguments: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode:
        raise ValueError("source inventory requires a readable public Git checkout")
    return result.stdout


def _source_path(value: str) -> bool:
    path = PurePosixPath(value)
    return (
        path.is_relative_to(PurePosixPath("src/verifier"))
        and path.suffix in SOURCE_SUFFIXES
        and ".." not in path.parts
        and "\\" not in value
        and path.as_posix() == value
    )


def _reject_links(path: Path, root: Path) -> None:
    """Reject links and Windows reparse points, including parent directories."""
    if not path.is_relative_to(root):
        raise ValueError("source artifact escaped the selected root")
    current = path
    while True:
        metadata = current.lstat()
        if stat.S_ISLNK(metadata.st_mode) or (
            getattr(metadata, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        ):
            raise ValueError("source artifacts and their parent directories must not be links")
        if current == root:
            break
        current = current.parent


def _capture_snapshot(
    source_root: Path, include_untracked: Sequence[str] = ()
) -> tuple[dict[str, bytes], str, bool]:
    root = Path(os.path.abspath(source_root))
    _reject_links(root, root)
    if Path(_git(root, "rev-parse", "--show-toplevel").decode().strip()).resolve() != root:
        raise ValueError("source-root must be the exact public repository root")
    if _git(root, "remote", "get-url", "origin").decode().strip() not in PUBLIC_REMOTES:
        raise ValueError("source-root must identify the public TimeLordRaps/verifier repository")
    tracked: set[str] = set()
    for entry in _git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if not entry:
            continue
        metadata, raw_path = entry.split(b"\t", 1)
        path = raw_path.decode("utf-8")
        if path not in FIXED_FILES and not _source_path(path):
            continue
        mode, _, stage = metadata.decode("ascii").split()
        if mode not in {"100644", "100755"} or stage != "0":
            raise ValueError("source inventory must contain only unconflicted regular files")
        tracked.add(path)
    if not FIXED_FILES <= tracked:
        raise ValueError("public source inventory lacks a required fixed metadata file")
    untracked = {
        entry.decode("utf-8")
        for entry in _git(root, "ls-files", "--others", "--exclude-standard", "-z").split(b"\0")
        if entry and _source_path(entry.decode("utf-8"))
    }
    selected = set(include_untracked)
    if len(selected) != len(include_untracked) or not selected <= untracked:
        raise ValueError("each include-untracked path must name one untracked public source file")
    if untracked - selected:
        raise ValueError(
            "untracked public source files require explicit --include-untracked paths; "
            "review and name each intended file or use a fully tracked checkout"
        )
    captured: dict[str, bytes] = {}
    for name in sorted(tracked | selected):
        path = root / name
        _reject_links(path, root)
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("source inventory contains a non-regular file")
        captured[name] = path.read_bytes()
    head = _git(root, "rev-parse", "HEAD").decode("ascii").strip()
    dirty = bool(_git(root, "status", "--porcelain=v1", "--untracked-files=normal"))
    return captured, head, dirty


def build_package(
    source_root: Path, package_version: str, include_untracked: Sequence[str] = (),
    *, archive_compression: str = "stored",
) -> StoredComponentPackage:
    """Retain bytes, not an installed runtime or independently qualified verifier."""
    _archive_compression(archive_compression)
    captured, head, dirty = _capture_snapshot(source_root, include_untracked)
    for module in (catalog_module, reference_module):
        expected_path = "src/" + module.__name__.replace(".", "/") + ".py"
        if captured.get(expected_path) != Path(module.__file__).read_bytes():
            raise ValueError("captured catalog source differs from the exporting Python environment")
    registry = reference_module.reference_component_registry()
    family_count = len({family for component in registry.components for family in component.verifier_family_ids})
    direct_paths = _direct_source_paths(captured, registry)
    if len(captured) <= MAX_PACKAGE_ITEMS:
        selected_content = dict(captured)
        archived = False
    else:
        selected_content = {name: captured[name] for name in sorted(direct_paths)}
        selected_content[SOURCE_ARCHIVE_PATH] = _source_archive(captured, set(captured) - direct_paths)
        archived = True
    if len(selected_content) > MAX_PACKAGE_ITEMS:
        raise ValueError("direct contract and implementation artifacts exceed the package item bound")
    source_paths = tuple(name for name in selected_content
                         if name.startswith("src/verifier/") or name == SOURCE_ARCHIVE_PATH)
    artifacts = tuple(
        PackageArtifact(
            path=name,
            media_type=("application/zip" if name == SOURCE_ARCHIVE_PATH else
                        "application/json" if name.endswith(".json") else "text/plain"),
            content=content,
        )
        for name, content in selected_content.items()
    )
    dependencies = (
        PackageDependency("python-runtime", "Python >=3.10; runtime not included", ("pyproject.toml",)),
        PackageDependency(
            "declared-optional-dependencies",
            "Conditional extras declared in retained pyproject.toml; not bundled or resolved",
            ("pyproject.toml",),
        ),
    )
    package = StoredComponentPackage(
        package_id="timelordraps/verifier-reference-components",
        package_version=package_version,
        publisher="TimeLordRaps (unsigned declaration)",
        license="Apache-2.0",
        description=(
            f"Public source snapshot; Git HEAD {head}; working tree dirty={str(dirty).lower()}. "
            "Captured bytes, not HEAD alone, identify this snapshot. "
            + ("An inert deterministic archive manifests every selected public source byte; "
               "it and direct artifacts together retain the exact source inventory. " if archived else "")
            + f"{len(registry.components)} first-party entrypoints across {family_count} grouping labels, not independent integrations. "
            + "Not a wheel, installation archive, runtime, or conformance result. "
            + "Dependency closure NOT_ESTABLISHED; native runtime dependencies are not bundled."
        ),
        registry=registry,
        artifacts=artifacts,
        implementations=tuple(
            ImplementationBinding(
                component_id=component.component_id,
                implementation_ref=component.implementation_ref,
                artifact_paths=source_paths,
                dependency_ids=tuple(dependency.dependency_id for dependency in dependencies),
            )
            for component in registry.components
        ),
        dependencies=dependencies,
    )
    if archived and archive_compression == "deflate":
        # Admit the complete original stored package before transforming transport.
        compressed = _source_archive(
            captured, set(captured) - direct_paths, archive_compression="deflate"
        )
        package = replace(
            package,
            artifacts=tuple(
                replace(artifact, content=compressed)
                if artifact.path == SOURCE_ARCHIVE_PATH else artifact
                for artifact in package.artifacts
            ),
            description=package.description + (
                " Opt-in lossless deflate transport; original stored-package admission retained."
                " Compressed-byte replay requires the exact Python/compression-library environment."
            ),
        )
    return package


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    parser.add_argument("--package-version", required=True)
    parser.add_argument("--include-untracked", action="append", default=[])
    parser.add_argument("--archive-compression", choices=("stored", "deflate"), default="stored")
    arguments = parser.parse_args(argv)
    try:
        package = build_package(
            arguments.source_root, arguments.package_version, arguments.include_untracked,
            archive_compression=arguments.archive_compression,
        )
        save_component_package(package, arguments.output)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Package export refused: {exc}\n")
    print(f"Stored {len(package.registry.components)} declared components; package digest {package.canonical_digest()}")
    print("No component was executed; dependency closure NOT_ESTABLISHED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
