"""Terminology: application programming interface (API); command-line interface (CLI);
Hypertext Transfer Protocol Secure (HTTPS); identifier (ID);
JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256);
Verifier Standard (VSTD); YAML Ain't Markup Language (YAML).

Public, target-neutral CLI for the VSTD reference implementation.

This entry point deliberately excludes repository-specific generators and verifiers.
It operates on declared manifests, stored receipts, verification geometries, and
component packages and indexes. Package/index inspection, index search, and surface
planning never fetch, install, import, or execute components.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import shutil
import sys
from pathlib import Path
from typing import Any, Callable

from verifier.artifact_control import (
    freeze_artifact,
    seal_artifact,
    thaw_artifact,
    thawed_artifact_status,
    verify_frozen_artifact,
)
from verifier.core.checker import independence_is_evidenced
from verifier.core.geometry_io import load_verification_geometry
from verifier.core.platform_comparison import compare_platform_run_receipts
from verifier.core.run import (
    RunError,
    capture_run,
    describe_run_plan,
    find_run_receipts_impacted_by_revocation,
    inspect_run_receipt,
    is_generic_run_receipt,
    load_manifest,
    reproduce_run_receipt,
    validate_run_receipt,
)
from verifier.data.models import ProvenanceHypergraph
from verifier.data.receipt import reproduce_data_receipt, validate_data_receipt
from verifier.hardware.receipt import is_vstd3_receipt, load_vstd3_receipt
from verifier.hardware.validation import validate_vstd3_receipt
from verifier.runtime.hardware_cli import (
    add_vstd3_parsers,
    handle_vstd3_command,
    parse_verification_keys,
)
from verifier.runtime.experimental_workflow_cli import (
    add_experiment_parsers,
    handle_experiment_command,
)
from verifier.runtime.network_cli import add_network_parsers, handle_network_command
from verifier.runtime.demo import SCENARIOS, demo_report, emit_specimens, run_demo
from verifier.interoperability.catalog import AWARENESS_CLAIM_BOUNDARY, InteractionMode
from verifier.interoperability.control_surface import (
    analyze_verification_surface,
    plan_validation,
)
from verifier.interoperability.reference_catalog import (
    REFERENCE_CATALOG_CLAIM_BOUNDARY,
    reference_component_registry,
)


_STORED_PACKAGE_CLAIM_BOUNDARY = (
    "Stored package declarations and exact byte integrity only; no component is "
    "imported or executed. Packaging does not establish availability, correctness, "
    "authorship, authorization, native qualification, or executable dependency closure. "
    + AWARENESS_CLAIM_BOUNDARY
)


def _receipt_file(path_or_dir: Path) -> Path:
    return path_or_dir / "receipt.json" if path_or_dir.is_dir() else path_or_dir


def _read_receipt(path_or_dir: Path) -> dict[str, Any] | None:
    receipt_file = _receipt_file(path_or_dir)
    if not receipt_file.exists():
        return None
    try:
        payload = json.loads(receipt_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _is_data_receipt(payload: dict[str, Any]) -> bool:
    return payload.get("schema_version") == "verifier-data-1" and "hypergraph" in payload


def _load_hypergraph(path_or_dir: Path) -> tuple[dict[str, Any], ProvenanceHypergraph]:
    payload = _read_receipt(path_or_dir)
    if payload is None or not _is_data_receipt(payload):
        raise ValueError(
            "not a readable GRAPH-1 receipt with serialized schema_version identifier "
            f"verifier-data-1: {_receipt_file(path_or_dir)}"
        )
    return payload, ProvenanceHypergraph.from_dict(payload["hypergraph"])


def _within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _write_reproduction_bundle(
    manifest: dict[str, Any], manifest_dir: Path, output_dir: Path
) -> None:
    """Copy declared artifacts when a receipt is written outside its source tree."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "manifest.source.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
    )
    if output_dir.resolve() == manifest_dir.resolve():
        return

    cwd = Path(str(manifest.get("cwd", ".")))
    source_base = (manifest_dir / cwd).resolve()
    target_base = (output_dir / cwd).resolve()
    if not _within(target_base, output_dir.resolve()):
        raise RunError("cannot create a portable receipt bundle when cwd escapes the output directory")

    for entry in (*manifest.get("inputs", []), *manifest.get("outputs", [])):
        relative = Path(str(entry.get("path", "")))
        source = (source_base / relative).resolve()
        target = (target_base / relative).resolve()
        if not _within(source, source_base) or not _within(target, target_base):
            raise RunError(f"cannot bundle artifact path outside the declared cwd: {relative}")
        if not source.is_file():
            raise RunError(f"cannot bundle missing or non-file artifact: {relative}")
        target.parent.mkdir(parents=True, exist_ok=True)
        if source != target:
            shutil.copy2(source, target)


def _inspect_data_receipt(path_or_dir: Path) -> int:
    try:
        payload, graph = _load_hypergraph(path_or_dir)
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    print("=" * 70)
    print(f"GRAPH RECEIPT: {payload.get('receipt_id')}")
    print("=" * 70)
    print(f"Canonical Digest: {payload.get('canonical_digest')}")
    print(f"Target Artifact:  {payload.get('dataset_spec', {}).get('target_artifact_id')}")
    print(f"Checker Verdict:  {payload.get('independent_audit', {}).get('overall_verdict')}")
    basis = payload.get("independent_audit", {}).get("independence_basis", {})
    print(
        "Independence:     "
        + ("EVIDENCED" if independence_is_evidenced(basis) else "NOT_DEMONSTRATED")
    )
    print(f"Artifacts:        {len(graph.artifacts)}")
    print(f"Transformations:  {len(graph.transformations)}")
    print("=" * 70)
    return 0


def _run_receipt_handler_as_json(
    command: str, receipt_kind: str, handler: Callable[[], int]
) -> int:
    """Keep the common receipt commands machine-readable without changing their APIs."""

    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        exit_code = handler()
    result = (
        "COMPLETED"
        if exit_code == 0
        else "UNSUPPORTED"
        if exit_code == 2
        else "FAILED"
    )
    print(
        json.dumps(
            {
                "command": command,
                "receipt_kind": receipt_kind,
                "result": result,
                "exit_code": exit_code,
                "messages": stdout.getvalue().splitlines(),
                "errors": stderr.getvalue().splitlines(),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return exit_code


def _receipt_command_failure(args: argparse.Namespace, message: str) -> int:
    if args.json:
        print(
            json.dumps(
                {
                    "command": args.command,
                    "receipt_kind": "UNKNOWN",
                    "result": "FAILED",
                    "exit_code": 1,
                    "messages": [],
                    "errors": [message],
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(f"[FAIL] {message}", file=sys.stderr)
    return 1


_MEMORY_UNKNOWN_SCHEMA = "verifier-public-cli-unknown-1"
_MEMORY_UNKNOWN_REASON = "LOCAL_MEMORY_UNAVAILABLE"
_MEMORY_UNKNOWN_BOUNDARY = (
    "The selected public CLI command did not complete; no command outcome, "
    "claim truth, or release clearance is established."
)
_MEMORY_UNKNOWN_MESSAGE = (
    "selected command did not complete because local memory was unavailable"
)


def _memory_unknown(args: argparse.Namespace) -> int:
    if bool(getattr(args, "json", False)):
        print(
            json.dumps(
                {
                    "schema_version": _MEMORY_UNKNOWN_SCHEMA,
                    "status": "UNKNOWN",
                    "reason": _MEMORY_UNKNOWN_REASON,
                    "command": args.command,
                    "claim_boundary": _MEMORY_UNKNOWN_BOUNDARY,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(f"[UNKNOWN] {_MEMORY_UNKNOWN_MESSAGE}", file=sys.stderr)
    return 2


_FOCUS_CHARACTERS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/-"
)


def _safe_focus(value: Any, *, maximum: int) -> str | None:
    """Retain one bounded command selector without reflecting unsafe text."""

    if type(value) is not str or not (1 <= len(value) <= maximum):
        return None
    if not value[0].isascii() or not value[0].isalnum():
        return None
    if any(character not in _FOCUS_CHARACTERS for character in value):
        return None
    return value


def _safe_exception_code(exc: BaseException, fallback: str) -> str:
    """Return a bounded machine code, never arbitrary exception prose."""

    try:
        candidate = str(exc)
    except Exception:
        return fallback
    if (
        1 <= len(candidate) <= 128
        and candidate[0] in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        and all(character in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_:-" for character in candidate)
    ):
        return candidate
    return fallback


def _safe_exception_locus(
    exc: BaseException, fallback: str,
) -> tuple[str, str | None]:
    """Split a bounded ``CODE:object-id`` without exposing exception prose.

    Some source-binding validators identify the exact package object after a
    colon.  The legacy code validator deliberately rejects lowercase text, so
    passing the whole value through it erased that useful remediation locus.
    Keep the machine code and the separately validated focus identifier; all
    other exception shapes retain the generic boundary.
    """

    try:
        candidate = str(exc)
    except Exception:
        return fallback, None
    if candidate.count(":") != 1:
        return _safe_exception_code(exc, fallback), None
    code, locus = candidate.split(":", 1)
    if (
        1 <= len(code) <= 128
        and code[0] in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        and all(character in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for character in code)
        and _safe_focus(locus, maximum=256) is not None
    ):
        return code, locus
    return fallback, None


def _outer_exception(args: argparse.Namespace, exc: BaseException) -> int:
    """Emit a fail-closed, JSON-safe command envelope for uncaught failures."""

    command = _safe_focus(getattr(args, "command", None), maximum=64) or "command"
    object_id = _safe_focus(getattr(args, "object", None), maximum=256)
    obligation_id = _safe_focus(
        getattr(args, "obligation", None), maximum=512,
    )
    source_drift = (
        exc.__class__.__name__ == "EstateError"
        and exc.__class__.__module__ == "verifier.runtime.self_polish_estate"
    )
    if source_drift:
        status = "UNKNOWN"
        gate_id = "source-freshness"
        code = _safe_exception_code(exc, "PUBLIC_CLI_SOURCE_FRESHNESS_UNKNOWN")
        reason = (
            "The selected source changed while the command was executing, so "
            "current source freshness is not established."
        )
        next_action = (
            "Keep the selected source unchanged, resolve the named freshness "
            "blocker, and rerun the exact retained argv."
        )
        if code == "PYPROJECT_PARSER_UNAVAILABLE":
            reason = (
                "The configuration parser is unavailable, so the selected "
                "configuration census is not established."
            )
            next_action = (
                "On Python 3.10 install the optional discovery-toml extra, "
                "then rerun the exact retained argv."
            )
    else:
        status = "FAIL"
        gate_id = "command-dispatch"
        code, exception_locus = _safe_exception_locus(
            exc, "PUBLIC_CLI_COMMAND_REJECTED"
        )
        reason = (
            "The selected command was rejected before a trustworthy result "
            "was produced."
        )
        next_action = (
            "Repair the named command contract failure and rerun the exact "
            "retained argv."
        )
        if code.startswith("PARTITION_ORIGINAL_KIND_") and exception_locus:
            gate_id = "original-kind-source-binding"
            object_id = object_id or exception_locus
            obligation_id = (
                obligation_id
                or "PACKAGE-PREREQUISITE-original-kind-catalog-source-binding"
            )
            reason = (
                "The original-kind catalog binding for the named package "
                "object differs from current semantic ownership or source."
            )
            next_action = (
                "Re-audit and refresh the named original-kind catalog row "
                "against current owned paths and source bytes, then rerun "
                "the exact retained argv."
            )

    tier = _safe_focus(getattr(args, "tier", None), maximum=1)
    if command == "gate" and object_id is not None and obligation_id is not None:
        rerun = [
            "vstd", "gate", "--object", object_id,
            "--obligation", obligation_id,
        ]
    elif command == "polish" and tier in {"0", "1", "2", "3", "4"}:
        object_id = object_id or "repository-root"
        obligation_id = obligation_id or f"PACKAGE-PREREQUISITE-polish-{tier}-execution"
        rerun = ["vstd", "polish", tier, "--json"]
    else:
        object_id = object_id or "repository-root"
        obligation_id = obligation_id or f"CLI-PREREQUISITE-{command}-execution"
        rerun = ["vstd", command, "--help"]

    finding = {
        "scope": "object" if object_id != "repository-root" else "repository",
        "object_id": object_id,
        "object_kind": "UNRESOLVED",
        "coordinate": "CLI-PREREQUISITE",
        "obligation_id": obligation_id,
        "obligation_name": "Complete the selected public command",
        "semantic_version": "1",
        "gate_id": gate_id,
        "status": status,
        "code": code,
        "reason": reason,
        "explanation": reason,
        "next_action": next_action,
        "rerun_argv": rerun,
    }
    report = {
        "schema_version": "verifier-public-cli-exception-1",
        "status": status,
        "command": command,
        "object_id": object_id,
        "obligation_id": obligation_id,
        "gate_id": gate_id,
        "blockers": [code],
        "findings": [finding],
        "polished": False,
        "release_authorized": False,
        "deployment_authorized": False,
        "claim_boundary": (
            "The public command did not complete. No object, obligation, "
            "package, release, or deployment conclusion is established."
        ),
    }
    if bool(getattr(args, "json", False)):
        print(json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(f"[{status}] {reason}", file=sys.stderr)
        print("  Next: " + next_action, file=sys.stderr)
    return 2 if status == "UNKNOWN" else 1


def build_parser(*, run_metadata: dict[str, str] | None = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vstd",
        description="Target-neutral VSTD receipt and provenance reference runtime.",
        epilog="\n".join((
            "new here?          run `vstd start` for the ordered path from "
            "nothing to a checked result.",
            "holding a result?  run `vstd explain <file.json>` to read it in "
            "plain language.",
            "most commands take --json for programmatic use.",
        )),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    from verifier import __version__

    parser.add_argument(
        "--version", action="version", version=f"vstd {__version__}",
        help="Show the installed verifier-standard version and exit.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    pending_parser = subparsers.add_parser(
        "source-profile-pending", help="Inspect incomplete source-profile associations without refresh."
    )
    pending_parser.add_argument("--root", required=True, help="Selected repository root.")
    pending_parser.add_argument("--carry", action="store_true", help="Replace the local registry to carry missing source associations as UNKNOWN; no review or conformance promotion.")
    pending_parser.add_argument("--coordinates", action="store_true", help="Return one bounded UNKNOWN coordinate page.")
    pending_parser.add_argument("--page-size", help="Maximum coordinates in a page (1 through 2048; default 256).")
    pending_parser.add_argument("--cursor", help="Exact next_cursor JSON from a previous page.")

    from verifier.runtime.accessibility_cli import add_accessibility_parsers
    add_accessibility_parsers(subparsers)

    from verifier.runtime.namespace_cli import add_namespace_parsers
    add_namespace_parsers(subparsers)

    from verifier.runtime.certification_cli import add_certification_parser
    add_certification_parser(subparsers)

    from verifier.runtime.gate import add_gate_parsers
    add_gate_parsers(subparsers, run_metadata=run_metadata)
    from verifier.runtime.language_runners import add_runner_parsers
    add_runner_parsers(subparsers)

    from verifier.runtime.current_object_cli import add_current_object_parsers
    add_current_object_parsers(subparsers)
    from verifier.runtime.native_operation_cli import add_native_operation_parsers
    add_native_operation_parsers(subparsers)
    from verifier.runtime.polish import add_polish_parsers
    add_polish_parsers(subparsers)
    from verifier.runtime.security_cli import add_security_parsers
    add_security_parsers(subparsers)
    from verifier.runtime.gates import add_gates_parser
    add_gates_parser(subparsers)
    from verifier.runtime.tier_zero_reasoning.cli import add_reasoning_parser
    add_reasoning_parser(subparsers)

    demo_parser = subparsers.add_parser(
        "demo",
        help="Run the side-effect-free VSTD adversarial flagship demonstration.",
    )
    demo_parser.add_argument(
        "--scenario",
        choices=("all", *SCENARIOS),
        default="all",
        help="Run all scenarios or one named scenario.",
    )
    demo_parser.add_argument("--json", action="store_true")
    demo_parser.add_argument(
        "--emit-specimens",
        metavar="DIR",
        help="Write deterministic JSON specimens and observations to DIR.",
    )

    run_parser = subparsers.add_parser(
        "run",
        help="Execute a trusted manifest without sandboxing and capture a VSTD receipt.",
    )
    run_parser.add_argument("manifest", help="JSON or YAML run manifest.")
    run_parser.add_argument("--output", help="Receipt output directory.")
    run_parser.add_argument("--receipt-id", help="Override the manifest claim id.")

    plan_parser = subparsers.add_parser(
        "plan", help="Show a manifest's declared command and paths without executing it."
    )
    plan_parser.add_argument("manifest", help="JSON or YAML run manifest.")
    plan_parser.add_argument("--json", action="store_true")

    compare_platforms_parser = subparsers.add_parser(
        "compare-platforms",
        help="Compare declared generic-run result surfaces across operating systems.",
    )
    compare_platforms_parser.add_argument(
        "receipts",
        nargs="+",
        help="Receipt directories or receipt.json files, one per declared platform.",
    )
    compare_platforms_parser.add_argument("--json", action="store_true")

    components_parser = subparsers.add_parser(
        "components",
        help="Inspect stored component declarations and byte integrity without execution.",
    )
    components_commands = components_parser.add_subparsers(
        dest="components_command", required=True
    )
    components_inspect_parser = components_commands.add_parser(
        "inspect", help="Read one local component package without importing its code."
    )
    components_inspect_parser.add_argument("package", help="Stored component package path.")
    components_inspect_parser.add_argument("--json", action="store_true")
    components_inspect_parser.add_argument(
        "--expected-sha256",
        metavar="HEX",
        help="Require this externally supplied canonical package SHA-256 digest.",
    )
    components_index_parser = components_commands.add_parser(
        "index", help="Inspect or search one bounded local component index."
    )
    components_index_commands = components_index_parser.add_subparsers(
        dest="components_index_command", required=True
    )
    components_index_inspect_parser = components_index_commands.add_parser(
        "inspect", help="Check one local index without fetching or opening its packages."
    )
    components_index_inspect_parser.add_argument("index", help="Stored component index path.")
    components_index_inspect_parser.add_argument("--json", action="store_true")
    components_index_inspect_parser.add_argument(
        "--expected-sha256",
        metavar="HEX",
        help="Require this externally supplied canonical index SHA-256 digest.",
    )
    components_index_search_parser = components_index_commands.add_parser(
        "search", help="Find exact declared matches in one local index; no ranking."
    )
    components_index_search_parser.add_argument("index", help="Stored component index path.")
    components_index_search_parser.add_argument("--schema-id", required=True)
    components_index_search_parser.add_argument(
        "--interaction-mode",
        required=True,
        choices=tuple(mode.value for mode in InteractionMode),
    )
    components_index_search_parser.add_argument("--relation-id")
    components_index_search_parser.add_argument("--mechanism-id")
    components_index_search_parser.add_argument("--json", action="store_true")
    components_index_search_parser.add_argument(
        "--expected-sha256",
        metavar="HEX",
        help="Require this externally supplied canonical index SHA-256 digest.",
    )

    surface_parser = subparsers.add_parser(
        "surface",
        help="Analyze holes in one strictly loaded VSTD-2 modeled verification surface.",
    )
    surface_commands = surface_parser.add_subparsers(
        dest="surface_command", required=True
    )
    surface_analyze_parser = surface_commands.add_parser(
        "analyze",
        help="Emit deterministic modeled-surface diagnostics without executing a checker.",
    )
    surface_analyze_parser.add_argument("geometry", help="VSTD-2 geometry JSON path.")
    surface_analyze_parser.add_argument("--json", action="store_true")
    surface_analyze_parser.add_argument(
        "--plan",
        action="store_true",
        help=(
            "Add an experimental catalog match plan (first-party by default); no component is "
            "selected or executed."
        ),
    )
    surface_analyze_parser.add_argument(
        "--package",
        metavar="PACKAGE",
        help="With --plan, use the registry in this local stored component package.",
    )
    surface_analyze_parser.add_argument(
        "--expected-package-sha256",
        metavar="HEX",
        help="With --plan --package, require this canonical package SHA-256 digest.",
    )

    for command, help_text in (
        ("validate", "Run implemented receipt checks; Graph candidate validation is not conformance."),
        ("inspect", "Inspect a generic-run or GRAPH receipt; validate and report VSTD-3."),
        ("reproduce", "Replay the mechanisms available in a stored receipt."),
    ):
        command_parser = subparsers.add_parser(command, help=help_text)
        command_parser.add_argument("receipt", help="Receipt directory or receipt.json.")
        command_parser.add_argument("--json", action="store_true")
        if command in {"validate", "inspect"}:
            command_parser.add_argument(
                "--key", action="append", default=[], metavar="KEY_ID=HEX"
            )
        if command == "reproduce":
            command_parser.add_argument(
                "--rerun",
                action="store_true",
                help="Generic-run receipts only: execute the recorded command again.",
            )

    impact_parser = subparsers.add_parser(
        "impact", help="Find run receipts affected by a provenance-artifact revocation."
    )
    impact_parser.add_argument("dataset_receipt")
    impact_parser.add_argument("artifact_id")
    impact_parser.add_argument("--search-root", default="receipts")

    data_parser = subparsers.add_parser("data", help="Inspect a stored GRAPH hypergraph.")
    data_commands = data_parser.add_subparsers(dest="data_command", required=True)

    trace_parser = data_commands.add_parser("trace")
    trace_parser.add_argument("artifact_id")
    trace_parser.add_argument("--receipt", required=True)
    trace_parser.add_argument(
        "--direction", choices=("ancestors", "descendants", "blast_radius"), default="ancestors"
    )

    graph_parser = data_commands.add_parser("graph")
    graph_parser.add_argument("receipt")

    export_parser = data_commands.add_parser("export")
    export_parser.add_argument("receipt")

    topology_parser = data_commands.add_parser(
        "topology", help="Analyze a bounded, explicitly interpreted graph; no conformance result."
    )
    topology_parser.add_argument("receipt")
    topology_parser.add_argument("--contract", required=True)
    topology_parser.add_argument("--max-assignments", type=int, default=4096)
    topology_parser.add_argument("--json", action="store_true")

    artifact_parser = subparsers.add_parser(
        "artifact",
        help="Freeze exact artifact bytes, add or verify a seal, or thaw a descendant.",
    )
    artifact_commands = artifact_parser.add_subparsers(
        dest="artifact_command", required=True
    )
    freeze_parser = artifact_commands.add_parser(
        "freeze",
        help=(
            "Copy exact ordinary file or directory bytes into a new guarded bundle; "
            "symbolic-link sources are refused."
        ),
    )
    freeze_parser.add_argument("source")
    freeze_parser.add_argument("bundle")
    freeze_parser.add_argument("--media-type", default="application/octet-stream")
    freeze_parser.add_argument("--parent", action="append", default=[])
    freeze_parser.add_argument("--context", action="append", default=[])
    freeze_parser.add_argument("--json", action="store_true")

    seal_parser = artifact_commands.add_parser(
        "seal", help="Add a readable finite self-closing Ed25519 seal."
    )
    seal_parser.add_argument("bundle")
    seal_parser.add_argument("--private-key", required=True)
    seal_parser.add_argument("--json", action="store_true")

    verify_parser = artifact_commands.add_parser(
        "verify", help="Recompute exact bytes, guards, seals, and optional external anchors."
    )
    verify_parser.add_argument("bundle")
    verify_parser.add_argument("--expected-artifact-id")
    verify_parser.add_argument("--expected-key-id")
    verify_parser.add_argument(
        "--freeze-only",
        action="store_true",
        help="Accept a clean freeze without claiming seal-backed identity.",
    )
    verify_parser.add_argument("--json", action="store_true")

    thaw_parser = artifact_commands.add_parser(
        "thaw",
        help="Copy a clean sealed parent into a new, lexically absent mutable descendant.",
    )
    thaw_parser.add_argument("bundle")
    thaw_parser.add_argument("destination")
    thaw_parser.add_argument("--expected-artifact-id")
    thaw_parser.add_argument("--expected-key-id")
    thaw_parser.add_argument("--json", action="store_true")

    status_parser = artifact_commands.add_parser(
        "status",
        help=(
            "Compare a descendant with recorded sidecar metadata, or verify current "
            "equality against a supplied sealed parent."
        ),
    )
    status_parser.add_argument("artifact")
    status_parser.add_argument("--record")
    status_parser.add_argument(
        "--parent-bundle",
        help="Actual frozen parent bundle required to establish THAWED_CLEAN or THAWED_DIRTY.",
    )
    status_parser.add_argument("--expected-artifact-id")
    status_parser.add_argument("--expected-key-id")
    status_parser.add_argument("--json", action="store_true")
    add_experiment_parsers(subparsers)
    add_vstd3_parsers(subparsers)
    add_network_parsers(subparsers)

    publish_parser = subparsers.add_parser(
        "publish",
        help="Submit a preflighted claim and receipt for authenticated storage and human review.",
    )
    publish_parser.add_argument(
        "receipt",
        nargs="?",
        help="Path to receipt.json, claim packet JSON, or directory containing receipt and claim.",
    )
    publish_parser.add_argument(
        "--claim",
        help="Optional path to separate claim JSON if not bundled or co-located with receipt.",
    )
    publish_parser.add_argument(
        "--endpoint",
        default="https://claimgarden.com",
        help="Target Claim Garden HTTPS origin (default: https://claimgarden.com).",
    )
    publish_parser.add_argument(
        "--publisher-id",
        help="Registered publisher:sha256 identity submitting this claim (not the receipt notary).",
    )
    publish_parser.add_argument(
        "--credential-file",
        help="Publisher credential file containing the required bearer access token.",
    )
    publish_parser.add_argument(
        "--expected-head",
        help="Reserved silo-lineage option; rejected for claim storage.",
    )
    publish_parser.add_argument(
        "--genesis",
        action="store_true",
        help="Reserved silo-lineage option; rejected for claim storage.",
    )
    publish_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit canonical JSON result instead of formatted text.",
    )
    publish_parser.add_argument(
        "--sim-artifact", action="store_true",
        help="Treat the positional file as a bare SIM artifact for Claim Garden quarantine.",
    )
    publish_parser.add_argument("--sim-request", help="Independently selected native SIM request JSON file.")
    publish_parser.add_argument("--sim-policy", help="Independently selected native SIM policy JSON file.")
    publish_parser.add_argument("--source-digest", help="Expected SHA-256 digest of exact bare SIM upload bytes.")
    from verifier.interoperability.gated_publish import add_gated_publish_options
    add_gated_publish_options(publish_parser, subparsers)
    publish_parser.add_argument("--facet-inventory", help="Independent exact namespace facet inventory for local clearance preparation.")
    publish_parser.add_argument("--facet-specification", help="Independent versioned abstract facet and interaction requirements.")
    publish_parser.add_argument("--facet-policy", help="Independent exact facet inventory/specification/native-rule admission policy.")
    publish_parser.add_argument("--dependency-policy", help="Independent host-selected certificate dependency profile policy for clearance preparation.")
    publish_parser.add_argument("--clearance", help="Independently replay automatic-gates clearance before local publication preparation.")
    publish_parser.add_argument("--preparation-contract", help="Independently selected workflow preparation contract bytes for clearance replay.")
    publish_parser.add_argument("--preparation-contract-digest", help="Exact independently selected preparation contract digest (sha256:...).")
    publish_parser.add_argument("--git-root", help="Git object source for explicitly selected committed preparation analysis.")
    return parser


def _handle_receipt_command(args: argparse.Namespace) -> int:
    receipt_path = Path(args.receipt).resolve()
    payload = _read_receipt(receipt_path)
    if payload is None:
        return _receipt_command_failure(
            args, f"Receipt is missing or malformed: {_receipt_file(receipt_path)}"
        )

    if is_generic_run_receipt(payload):
        if args.command == "validate":
            handler = lambda: validate_run_receipt(receipt_path)
        elif args.command == "inspect":
            handler = lambda: inspect_run_receipt(receipt_path)
        else:
            handler = lambda: reproduce_run_receipt(receipt_path, rerun=args.rerun)
        return (
            _run_receipt_handler_as_json(args.command, "generic_computational_run", handler)
            if args.json
            else handler()
        )

    if _is_data_receipt(payload):
        if args.command == "validate":
            handler = lambda: validate_data_receipt(receipt_path)
        elif args.command == "inspect":
            handler = lambda: _inspect_data_receipt(receipt_path)
        elif args.rerun:
            handler = lambda: _receipt_command_failure(
                argparse.Namespace(command=args.command, json=False),
                "--rerun is not defined for stored GRAPH receipts",
            )
        else:
            handler = lambda: reproduce_data_receipt(receipt_path)
        return (
            _run_receipt_handler_as_json(args.command, "vstd_graph", handler)
            if args.json
            else handler()
        )

    if is_vstd3_receipt(payload):
        receipt = load_vstd3_receipt(receipt_path)
        if args.command == "reproduce":
            message = (
                "A stored hardware receipt cannot replay physical execution; use its "
                "declared emulator or vendor collection mechanism."
            )
            if args.json:
                return _run_receipt_handler_as_json(
                    args.command,
                    "vstd3_hardware",
                    lambda: (print(f"[UNSUPPORTED] {message}", file=sys.stderr) or 2),
                )
            print(f"[UNSUPPORTED] {message}", file=sys.stderr)
            return 2
        resolver, _ = parse_verification_keys(args.key)
        validation = validate_vstd3_receipt(receipt, key_resolver=resolver)
        result = {
            "status": validation.status.value,
            "schema_version": receipt.schema_version,
            "receipt_id": receipt.receipt_id,
            "canonical_digest": receipt.canonical_digest,
            "errors": list(validation.errors),
            "warnings": list(validation.warnings),
            "claims": [claim.to_dict() for claim in receipt.claim_evaluations],
        }
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print(f"[{result['status']}] VSTD 3 receipt {receipt.receipt_id}")
            print(f"  Canonical digest: {receipt.canonical_digest}")
            print(f"  Claims: {len(receipt.claim_evaluations)}")
            for message in (*validation.errors, *validation.warnings):
                print(f"  - {message}")
        return 0 if validation.status.value == "PASS" else (1 if validation.status.value == "FAIL" else 2)

    return _receipt_command_failure(args, "Unsupported receipt kind or schema")


def _handle_data_command(args: argparse.Namespace) -> int:
    if args.data_command == "topology":
        from verifier.runtime.graph_topology_cli import handle_graph_topology_command

        return handle_graph_topology_command(args)

    receipt_path = Path(args.receipt).resolve()
    try:
        payload, graph = _load_hypergraph(receipt_path)
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    if args.data_command == "export":
        print(json.dumps(payload["hypergraph"], indent=2, sort_keys=True))
        return 0

    if args.data_command == "graph":
        print("```mermaid")
        print("graph TD")
        for artifact in graph.artifacts.values():
            node_id = artifact.artifact_id.replace(":", "_").replace("-", "_")
            label = artifact.label.replace('"', "").replace("'", "")
            print(f'    {node_id}["{label}"]')
        for transform in graph.transformations.values():
            transform_id = transform.transformation_id.replace(":", "_").replace("-", "_")
            label = transform.label.replace('"', "").replace("'", "")
            print(f'    {transform_id}{{"{label}"}}')
            for input_port in transform.inputs:
                artifact_id = input_port.artifact_id.replace(":", "_").replace("-", "_")
                print(f"    {artifact_id} -->|{input_port.role}| {transform_id}")
            for output_port in transform.outputs:
                artifact_id = output_port.artifact_id.replace(":", "_").replace("-", "_")
                print(f"    {transform_id} -->|{output_port.role}| {artifact_id}")
        print("```")
        return 0

    artifact_id = args.artifact_id
    if artifact_id not in graph.artifacts:
        print(f"[FAIL] Unknown artifact id: {artifact_id}", file=sys.stderr)
        return 1
    if args.direction == "ancestors":
        selected = sorted(graph.ancestors([artifact_id]))
    elif args.direction == "descendants":
        selected = sorted(graph.descendants([artifact_id]))
    else:
        selected = graph.blast_radius(artifact_id)
    print(json.dumps({"artifact_id": artifact_id, "direction": args.direction, "matches": selected}))
    return 0


def _handle_components_command(args: argparse.Namespace) -> int:
    if args.components_command == "index":
        from verifier.interoperability.component_index import load_component_index

        if (
            args.components_index_command == "search"
            and args.relation_id is None
            and args.mechanism_id is None
        ):
            raise ValueError("index search requires --relation-id or --mechanism-id")
        index = load_component_index(args.index, expected_digest=args.expected_sha256)
        if args.components_index_command == "inspect":
            report = index.inspect()
            if args.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print("[INDEX INTEGRITY; LOCAL ONLY; NO FETCH OR EXECUTION]")
                print(f"  Canonical digest: {index.canonical_digest()}")
                print(f"  Packages:         {len(index.packages)}")
                print(f"  Boundary:         {report['claim_boundary']}")
            return 0
        report = index.search_exact(
            schema_id=args.schema_id,
            interaction_mode=InteractionMode(args.interaction_mode),
            relation_id=args.relation_id,
            mechanism_id=args.mechanism_id,
        )
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(f"[{report['result']}]")
            print(f"  Matches:  {len(report['matches'])}")
            for match in report["matches"]:
                print(
                    f"  {match['component']['component_id']} @ "
                    f"sha256:{match['package_sha256']}"
                )
            print(f"  Boundary: {report['claim_boundary']}")
        return 0

    from verifier.interoperability.storage import load_component_package

    package = load_component_package(args.package, expected_digest=args.expected_sha256)
    if args.json:
        print(json.dumps(package.inspect(), indent=2, sort_keys=True))
    else:
        print("[PACKAGE INTEGRITY; NO EXECUTION]")
        print(f"  Canonical digest: {package.canonical_digest()}")
        print(f"  Components:       {len(package.registry.components)}")
        print(f"  Boundary: {_STORED_PACKAGE_CLAIM_BOUNDARY}")
        print(json.dumps(package.inspect(), indent=2, sort_keys=True))
    return 0


def _handle_surface_command(args: argparse.Namespace) -> int:
    if (args.package is not None or args.expected_package_sha256 is not None) and not args.plan:
        raise ValueError("package options require --plan")
    if args.expected_package_sha256 is not None and args.package is None:
        raise ValueError("--expected-package-sha256 requires --package")
    geometry = load_verification_geometry(Path(args.geometry).resolve())
    analysis = analyze_verification_surface(geometry)
    report: dict[str, Any] = analysis.to_dict()
    plan = None
    if args.plan:
        package = None
        if args.package is not None:
            from verifier.interoperability.storage import load_component_package

            package = load_component_package(
                args.package, expected_digest=args.expected_package_sha256
            )
        registry = package.registry if package is not None else reference_component_registry()
        plan = plan_validation(analysis, registry, package=package)
        family_count = len(
            {
                family
                for component in registry.components
                for family in component.verifier_family_ids
            }
        )
        report = {
            "analysis": analysis.to_dict(),
            "catalog": {
                "registry_version": registry.registry_version,
                "registry_digest": registry.canonical_digest(),
                "component_count": len(registry.components),
                "implementation_family_count": family_count,
                "claim_boundary": REFERENCE_CATALOG_CLAIM_BOUNDARY,
            },
            "plan": plan.to_dict(),
        }
        if package is not None:
            report["catalog"].update(
                source="STORED_COMPONENT_PACKAGE",
                package_digest=package.canonical_digest(),
                claim_boundary=_STORED_PACKAGE_CLAIM_BOUNDARY,
            )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    print(f"[MODELED SURFACE] {analysis.geometry_id}")
    print(f"  Ordinary closed: {str(analysis.ordinary_closed).lower()}")
    print(f"  Self closed:     {str(analysis.self_closed).lower()}")
    print(f"  Surface holes:  {len(analysis.holes)}")
    for hole in analysis.holes:
        print(
            f"  - {hole.kind.value}: {hole.source_kind} {hole.source_id} "
            f"({hole.native_status})"
        )
    print(f"  Boundary: {analysis.claim_boundary}")
    if plan is not None:
        matched = sum(candidate.component_id is not None for candidate in plan.candidates)
        print("[EXPERIMENTAL PLAN; NO EXECUTION]")
        print(f"  Candidates: {matched}/{len(plan.candidates)} matched")
        print(f"  Registry:   {plan.registry_version} ({plan.registry_digest})")
        if args.package is not None:
            print(f"  Package:    {report['catalog']['package_digest']}")
            print(f"  Source boundary: {_STORED_PACKAGE_CLAIM_BOUNDARY}")
        print(f"  Boundary:   {plan.claim_boundary}")
    return 0


def _print_artifact_result(result: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print(f"[{result.get('state', 'COMPLETED')}] artifact control")
    for key, value in result.items():
        if key != "state":
            print(f"  {key}: {value}")


def _handle_artifact_command(args: argparse.Namespace) -> int:
    if args.artifact_command == "freeze":
        result = freeze_artifact(
            args.source,
            args.bundle,
            media_type=args.media_type,
            parent_bundles=args.parent,
            context_bundles=args.context,
        )
        output = {"state": "FROZEN_UNSEALED", **result}
        _print_artifact_result(output, args.json)
        return 0
    if args.artifact_command == "seal":
        result = seal_artifact(args.bundle, args.private_key)
        output = {"state": "SEALED", **result}
        _print_artifact_result(output, args.json)
        return 0
    if args.artifact_command == "verify":
        verification = verify_frozen_artifact(
            args.bundle,
            expected_artifact_id=args.expected_artifact_id,
            expected_key_id=args.expected_key_id,
            require_seal=not args.freeze_only,
        )
        output = verification.to_dict()
        _print_artifact_result(output, args.json)
        if verification.state in {"SEALED", "FROZEN_UNSEALED"}:
            return 0
        return 2 if verification.state == "NOT_ESTABLISHED" else 1
    if args.artifact_command == "thaw":
        result = thaw_artifact(
            args.bundle,
            args.destination,
            expected_artifact_id=args.expected_artifact_id,
            expected_key_id=args.expected_key_id,
        )
        output = {"state": "THAWED_CLEAN", **result}
        _print_artifact_result(output, args.json)
        return 0
    result = thawed_artifact_status(
        args.artifact,
        args.record,
        parent_bundle=args.parent_bundle,
        expected_artifact_id=args.expected_artifact_id,
        expected_key_id=args.expected_key_id,
    )
    _print_artifact_result(result, args.json)
    if result["state"] == "THAWED_CLEAN":
        return 0
    if result["state"] == "NOT_ESTABLISHED":
        return 2
    return 1


# The parser-registered subcommands of "vstd polish"; numeric self-polish tiers
# are dispatched before argparse so they cannot be mistaken for artifact paths.
# A test compares this set with the parser.
POLISH_SUBCOMMANDS = frozenset({
    "0", "1", "2", "3", "4",
    "catalog", "assess", "coverage", "check", "prepare", "report",
    "recheck-package",
    "application", "core-application",
})


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if (len(arguments) > 1 and arguments[0] == "polish"
            and arguments[1] in ("0", "1", "2", "3", "4")):
        numeric_args = argparse.Namespace(
            command="polish", tier=arguments[1], json="--json" in arguments
        )
        try:
            from verifier.runtime.self_polish_tiers import handle_self_polish_tier_argv
            return handle_self_polish_tier_argv(arguments[1:])
        except MemoryError:
            return _memory_unknown(numeric_args)
        except Exception as exc:
            return _outer_exception(numeric_args, exc)
    parser = build_parser()
    # A bare `vstd` is the first thing most people type. argparse's own answer
    # is a usage error on stderr listing every subcommand and naming none of
    # them as the place to begin, which is the least useful moment in the tool.
    if not arguments:
        parser.print_help()
        return 2
    if (len(arguments) > 1 and arguments[0] == "polish" and not arguments[1].startswith("-")
            and arguments[1] not in POLISH_SUBCOMMANDS):
        # "vstd polish PATH ..." prepares PATH with the gates preparation report; an explicit --report-format after it wins.
        arguments[1:1] = ["prepare", "--report-format", "verifier-polish-preparation-1"]
    args = parser.parse_args(arguments)
    try:
        if args.command == "source-profile-pending":
            from verifier.runtime.package_source_profile_diagnostic import handle_pending_profile
            return handle_pending_profile(args)
        if args.command == "template":
            from verifier.runtime.namespace_cli import handle_template
            return handle_template(args)
        if args.command == "format":
            from verifier.runtime.namespace_cli import handle_format
            return handle_format(args)
        if args.command == "publish" and args.clearance:
            from verifier.runtime.clearance_publish import handle_clearance_publish
            return handle_clearance_publish(args)
        if args.command == "publish" and any((args.preparation_contract, args.preparation_contract_digest, args.git_root)):
            parser.error("preparation replay selections require --clearance")
        if args.command == "publish" and any((args.dependency_policy, args.facet_inventory, args.facet_specification, args.facet_policy)):
            parser.error("dependency and facet requirements require --clearance")
        if args.command == "publish":
            if not args.receipt:
                parser.error("publish requires a receipt or the --clearance preparation mode")
            if args.sim_artifact:
                if args.gated or args.claim or args.expected_head or args.genesis:
                    parser.error("SIM artifact submission cannot mix with gated, claim, or silo options")
                if any((args.artifact,args.request,args.certificate,args.policy,args.manifest,args.dry_run,args.output,
                        args.private_review_consent,args.expected_checker_coordinate)):
                    parser.error("SIM artifact submission cannot use gated publication options")
                if not all((args.sim_request, args.sim_policy, args.source_digest,
                            args.publisher_id, args.credential_file)):
                    parser.error("SIM artifact submission requires request, policy, source digest, publisher and credential")
            elif any((args.sim_request, args.sim_policy, args.source_digest)):
                parser.error("SIM request, policy and source digest require --sim-artifact")
        if args.command == "publish" and not args.gated:
            if not args.publisher_id or not args.credential_file:
                parser.error("publish requires --publisher-id and --credential-file")
            if any((args.artifact,args.request,args.certificate,args.policy,args.manifest,args.dry_run,args.output,
                    args.private_review_consent,args.expected_checker_coordinate)):
                parser.error("gated publication options require --gated")
        if args.command in ("start", "explain"):
            from verifier.runtime.accessibility_cli import handle_accessibility_command
            return handle_accessibility_command(args)
        if args.command == "certification":
            from verifier.runtime.certification_cli import handle_certification_command
            return handle_certification_command(args)
        if args.command == "gate":
            from verifier.runtime.gate import handle_gate_command
            return handle_gate_command(args)
        if args.command == "runner":
            from verifier.runtime.language_runners import handle_runner_command
            return handle_runner_command(args)
        if args.command == "current-object":
            from verifier.runtime.current_object_cli import handle_current_object_command
            return handle_current_object_command(args)
        if args.command == "operations":
            from verifier.runtime.native_operation_cli import handle_native_operation_command
            return handle_native_operation_command(args)
        if args.command == "polish":
            from verifier.runtime.polish import handle_polish_command
            return handle_polish_command(args)
        if args.command == "security":
            from verifier.runtime.security_cli import handle_security_command
            return handle_security_command(args)
        if args.command == "gates":
            from verifier.runtime.gates import handle_gates_command
            return handle_gates_command(args)
        if args.command == "reasons":
            from verifier.runtime.tier_zero_reasoning.cli import handle_reasoning_command
            return handle_reasoning_command(args)
        if args.command == "demo":
            results = run_demo(args.scenario)
            report = demo_report(results)
            if args.emit_specimens:
                emit_specimens(results, Path(args.emit_specimens).resolve())
            if args.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print("VSTD flagship adversarial demo")
                print(
                    f"{report['successful_scenarios']}/{report['scenario_count']} "
                    "scenarios behaved as required."
                )
                for result in results:
                    marker = "DEMO OK" if result.ok else "DEMO FAILED"
                    print(f"[{marker}] {result.title}")
                    print(f"  expected: {result.expected}")
                    print(f"  observed: {result.observed}")
                    print(f"  detail:   {result.details}")
                print(f"Boundary: {report['claim_boundary']}")
                if args.emit_specimens:
                    print(f"Specimens: {Path(args.emit_specimens).resolve()}")
            return 0 if report["status"] == "OK" else 1

        if args.command == "plan":
            manifest_path = Path(args.manifest).resolve()
            manifest = load_manifest(manifest_path)
            plan = describe_run_plan(manifest, manifest_path.parent)
            if args.json:
                print(json.dumps(plan, indent=2, sort_keys=True))
            else:
                print("[NO EXECUTION] Manifest plan")
                print(f"  Command: {' '.join(plan['command'])}")
                print(f"  CWD:     {plan['cwd']['resolved']}")
                print(f"  Repo:    {plan['repo_dir']['resolved']}")
                print("  Warning: execution is not sandboxed; declared paths are capture scope only.")
                external = [
                    item
                    for item in (plan["cwd"], plan["repo_dir"], *plan["inputs"], *plan["outputs"])
                    if item["outside_manifest_directory"]
                ]
                print(f"  Declared paths outside manifest directory: {len(external)}")
            return 0

        if args.command == "run":
            manifest_path = Path(args.manifest).resolve()
            manifest = load_manifest(manifest_path)
            print(
                "[UNSANDBOXED EXECUTION] Run only trusted manifests inside an "
                "isolation boundary appropriate to the declared command.",
                file=sys.stderr,
            )
            receipt = capture_run(
                manifest,
                manifest_dir=manifest_path.parent,
                receipt_id=args.receipt_id,
            )
            output_dir = Path(args.output).resolve() if args.output else manifest_path.parent
            _write_reproduction_bundle(manifest, manifest_path.parent, output_dir)
            receipt_path = receipt.save_to_directory(output_dir)
            print(f"[SUCCESS] Receipt generated at: {receipt_path}")
            print(f"          Receipt ID: {receipt.receipt_id}")
            print(f"          Canonical Digest: {receipt.canonical_digest}")
            return 0 if receipt.execution.outcome == "COMPLETED" else 1

        if args.command == "compare-platforms":
            comparison = compare_platform_run_receipts(args.receipts)
            report = comparison.to_dict()
            if args.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print(f"[{comparison.status.value}] {comparison.reason}")
                print(
                    "  Required platforms: "
                    + (", ".join(comparison.required_platforms) or "none")
                )
                print(
                    "  Observed platforms: "
                    + (", ".join(comparison.observed_platforms) or "none")
                )
                for error in comparison.errors:
                    print(f"  Error: {error}")
                for difference in comparison.differences:
                    print(
                        "  Difference: "
                        f"{difference.get('reference_platform')} -> "
                        f"{difference.get('observed_platform')} at "
                        f"{difference.get('path')}"
                    )
                print(f"  Boundary: {report['claim_boundary']}")
            return comparison.exit_code

        if args.command == "components":
            return _handle_components_command(args)

        if args.command == "surface":
            return _handle_surface_command(args)

        if args.command in {"validate", "inspect", "reproduce"}:
            return _handle_receipt_command(args)

        if args.command == "impact":
            impacted = find_run_receipts_impacted_by_revocation(
                Path(args.search_root).resolve(),
                _receipt_file(Path(args.dataset_receipt).resolve()),
                args.artifact_id,
            )
            print(json.dumps(impacted, indent=2, sort_keys=True))
            return 0

        if args.command == "data":
            return _handle_data_command(args)
        if args.command == "artifact":
            return _handle_artifact_command(args)
        if args.command == "experiment":
            return handle_experiment_command(args)
        if args.command == "network":
            return handle_network_command(args)
        if args.command == "account" or (args.command == "publish" and args.gated):
            from verifier.interoperability.gated_publish import handle_gated_publish_command
            return handle_gated_publish_command(args)
        if args.command == "publish":
            from verifier.interoperability.claim_garden import (
                ClaimGardenClientError,
                publish_claim,
            )

            try:
                if args.sim_artifact:
                    from verifier.interoperability.artifact_publish import read_intent_object, publish_sim_artifact
                    result = publish_sim_artifact(
                        args.receipt,
                        expected_source_digest=args.source_digest,
                        expected_request=read_intent_object(args.sim_request),
                        policy=read_intent_object(args.sim_policy),
                        endpoint=args.endpoint,
                        publisher_id=args.publisher_id,
                        credential_file=args.credential_file,
                    )
                else:
                    result = publish_claim(
                        args.receipt,
                        claim=args.claim,
                        endpoint=args.endpoint,
                        publisher_id=args.publisher_id,
                        credential_file=args.credential_file,
                        expected_head=args.expected_head,
                        genesis=args.genesis,
                    )
            except ClaimGardenClientError as exc:
                if args.json:
                    print(
                        json.dumps(
                            {"error": str(exc), "result": "REJECTED"},
                            indent=2,
                            sort_keys=True,
                        )
                    )
                else:
                    print(f"[FAIL] {exc}", file=sys.stderr)
                return 1

            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                status_label = (
                    result.get("status") or result.get("result") or "SUBMITTED"
                )
                claim_id = result.get("claim_id") or args.receipt
                print(f"[{status_label}] {claim_id}")
                if "receipt_id" in result:
                    print(f"  Receipt ID:       {result['receipt_id']}")
                if "claim_digest" in result:
                    print(f"  Claim Digest:     {result['claim_digest']}")
                if "state" in result:
                    print(f"  State:            {result['state']}")
                if "publication_gate" in result:
                    print(f"  Publication Gate: {result['publication_gate']}")
                if "publication" in result:
                    print(f"  Publication:      {result['publication']}")
            return (
                0
                if result.get("status") == "ADMITTED"
                or result.get("result") == "SUBMITTED"
                else 1
            )
        if args.command in {"hardware", "continuity", "fleet", "evidence", "claims"}:
            return handle_vstd3_command(args)
    except MemoryError:
        return _memory_unknown(args)
    except (OSError, RunError, ValueError, KeyError) as exc:
        # Focused gate JSON is itself a verification interface: even a failure
        # outside the gate module must preserve the selected remediation locus.
        # Other legacy commands retain their established stderr contract.
        if args.command == "gate" and bool(getattr(args, "json", False)):
            return _outer_exception(args, exc)
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        if args.command == "gate" and bool(getattr(args, "json", False)):
            return _outer_exception(args, exc)
        print("[FAIL] selected command did not complete", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
