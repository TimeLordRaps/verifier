#!/usr/bin/env python3
"""Terminology: application programming interface (API); command-line interface (CLI);
hash-based message authentication code (HMAC); International Organization for Standardization (ISO);
JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256);
Verifier Standard (VSTD); YAML Ain't Markup Language (YAML).

Generate the public CLI and top-level API reference page from the live implementation.

Nothing on the generated page is hand-written prose about behaviour: every command,
option, top-level export, signature, and listed pipeline edge is read out of the
importable package at build time. `scripts/check_presentation.py` and
`tests/test_presentation_surface.py` regenerate this file and fail closed when the
committed page drifts from the code."""

from __future__ import annotations

import argparse
import enum
import html
import importlib
import inspect
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))
OUTPUT = ROOT / "docs/reference.html"
SOURCE_BASE = "https://github.com/TimeLordRaps/verifier/blob/main/"

# command -> the declared implementation stages it dispatches into. Every target is
# imported during generation, so a rename or removal breaks the build rather than
# silently publishing a stale pipeline map.
PIPELINE: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "vstd certification catalog",
        "Lists the object-profile obligation catalogue and bounded native checker coverage.",
        ("verifier.core.profile_obligations:obligation_catalog",),
    ),
    (
        "vstd certification assess",
        "Executes externally admitted native obligation mechanisms and emits a new grounded certificate.",
        ("verifier.core.grounded_certification:build_grounded_certificate",),
    ),
    (
        "vstd certification check",
        "Rehashes and reruns a certificate against the consumer's expected request and admission policy.",
        ("verifier.core.grounded_certification:recheck_grounded_certificate",),
    ),
    (
        "vstd demo",
        "Runs the four adversarial specimens in-process and reports whether each "
        "defensive outcome matched its declared invariant.",
        ("verifier.runtime.demo:run_demo", "verifier.runtime.demo:demo_report"),
    ),
    (
        "vstd plan",
        "Resolves a manifest's command and declared paths without executing anything.",
        (
            "verifier.core.run_planning:load_manifest",
            "verifier.core.run_planning:describe_run_plan",
        ),
    ),
    (
        "vstd components inspect",
        "Loads a bounded stored component package and checks retained-byte bindings; "
        "does not extract, install, execute, or qualify its implementation.",
        ("verifier.interoperability.storage:load_component_package",),
    ),
    (
        "vstd components index inspect",
        "Loads one bounded local component index and checks its canonical identity; "
        "does not fetch packages or establish publisher identity or qualification.",
        ("verifier.interoperability.component_index:load_component_index",),
    ),
    (
        "vstd components index search",
        "Finds exact declared matches in one bounded local index without fetching, "
        "installing, executing, ranking, or selecting a latest version.",
        ("verifier.interoperability.component_index:load_component_index",),
    ),
    (
        "vstd surface analyze",
        "Strictly loads one VSTD-2 geometry and emits deterministic modeled-surface "
        "diagnostics; its optional experimental built-in or stored-package catalog "
        "plan remains nonexecuting.",
        (
            "verifier.core.geometry_io:load_verification_geometry",
            "verifier.interoperability.control_surface:analyze_verification_surface",
            "verifier.interoperability.reference_catalog:reference_component_registry",
            "verifier.interoperability.storage:load_component_package",
            "verifier.interoperability.control_surface:plan_validation",
        ),
    ),
    (
        "vstd run",
        "Executes a trusted manifest without sandboxing, captures the observed "
        "execution, and writes a canonically digested receipt.",
        (
            "verifier.core.run_planning:load_manifest",
            "verifier.core.run:capture_run",
            "verifier.core.receipt:compute_canonical_digest",
        ),
    ),
    (
        "vstd validate",
        "Dispatches on the receipt's serialized `schema_version` identifier and runs its implemented "
        "checks. Generic-run validation enforces its required structure and stable "
        "digest; other receipt kinds enforce their separately documented structure "
        "and evidence rules.",
        (
            "verifier.core.run_validation:validate_run_receipt",
            "verifier.data.receipt:validate_data_receipt",
            "verifier.hardware.validation:validate_vstd3_receipt",
        ),
    ),
    (
        "vstd inspect",
        "Prints the claim coordinate, digest, and verdict surface of a stored receipt.",
        (
            "verifier.core.run_inspection:inspect_run_receipt",
            "verifier.hardware.receipt:load_vstd3_receipt",
        ),
    ),
    (
        "vstd reproduce",
        "Replays only the mechanisms a stored receipt actually carries; physical "
        "hardware execution is refused rather than simulated.",
        (
            "verifier.core.run_reproduction:reproduce_run_receipt",
            "verifier.data.receipt:reproduce_data_receipt",
        ),
    ),
    (
        "vstd impact",
        "Finds stored run receipts whose recorded ancestry reaches a revoked "
        "provenance artifact.",
        ("verifier.core.run_impact:find_run_receipts_impacted_by_revocation",),
    ),
    (
        "vstd data",
        "Traces, renders, or exports the provenance hypergraph carried by a "
        "VSTD-Graph receipt.",
        ("verifier.data.models:ProvenanceHypergraph",),
    ),
    (
        "vstd artifact",
        "Freezes exact regular-file bytes, adds or verifies finite self-closing "
        "seals, and creates observable copy-on-write thaw descendants.",
        (
            "verifier.artifact_control:freeze_artifact",
            "verifier.artifact_control:seal_artifact",
            "verifier.artifact_control:verify_frozen_artifact",
            "verifier.artifact_control:thaw_artifact",
        ),
    ),
    (
        "vstd experiment",
        "Validates experimental workflow manifests or maps normalized GitHub snapshots "
        "without granting a VSTD verdict.",
        (
            "verifier.runtime.experimental_workflow_cli:handle_experiment_command",
            "verifier.experimental_workflow.profile:load_manifest",
            "verifier.experimental_workflow.github:github_snapshot_to_events",
        ),
    ),
    (
        "vstd hardware / continuity / fleet / evidence / claims",
        "Evaluates VSTD-3 substrate-accountability receipts, their continuity and "
        "fleet evidence, and their declared claims.",
        (
            "verifier.runtime.hardware_cli:handle_vstd3_command",
            "verifier.hardware.validation:validate_vstd3_receipt",
        ),
    ),
    (
        "vstd publish",
        "Checks local inputs and submits a claim and receipt for authenticated storage pending human review.",
        ("verifier.interoperability.claim_garden:publish_claim",),
    ),
)


class ReferenceBuildError(RuntimeError):
    pass


def _resolve(target: str) -> tuple[object, str]:
    module_name, _, attribute = target.partition(":")
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise ReferenceBuildError(f"pipeline target is not importable: {target}: {exc}") from exc
    if not hasattr(module, attribute):
        raise ReferenceBuildError(f"pipeline target no longer exists: {target}")
    return getattr(module, attribute), module_name


def _source_link(module_name: str) -> str:
    relative = "src/" + module_name.replace(".", "/") + ".py"
    if not (ROOT / relative).is_file():
        package_relative = "src/" + module_name.replace(".", "/") + "/__init__.py"
        if not (ROOT / package_relative).is_file():
            raise ReferenceBuildError(f"cannot locate source file for {module_name}")
        relative = package_relative
    return SOURCE_BASE + relative


def _summary(obj: object) -> str:
    doc = inspect.getdoc(obj) or ""
    return doc.split("\n\n", 1)[0].strip().replace("\n", " ")


def _esc(text: str) -> str:
    return html.escape(text, quote=False)


def _subparser_actions(parser: argparse.ArgumentParser) -> list[argparse._SubParsersAction]:
    return [
        action
        for action in parser._actions  # noqa: SLF001 - argparse exposes no public walk
        if isinstance(action, argparse._SubParsersAction)  # noqa: SLF001
    ]


def _walk(parser: argparse.ArgumentParser, help_text: str = "") -> list[dict[str, object]]:
    arguments: list[dict[str, str]] = []
    for action in parser._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction) or action.dest == "help":  # noqa: SLF001
            continue
        name = ", ".join(action.option_strings) if action.option_strings else (
            action.metavar or action.dest
        )
        choices = ""
        if action.choices:
            choices = "one of: " + ", ".join(str(choice) for choice in action.choices)
        arguments.append(
            {
                "name": str(name),
                "kind": (
                    "required option"
                    if action.option_strings and action.required
                    else "optional"
                    if action.option_strings
                    else "positional"
                ),
                "choices": choices,
                "default": "" if action.default in (None, False, [], "") else str(action.default),
                "help": action.help or "",
            }
        )
    commands: list[dict[str, object]] = [
        {"prog": parser.prog, "help": help_text, "arguments": arguments}
    ]
    for action in _subparser_actions(parser):
        help_by_name = {
            choice.dest: choice.help or "" for choice in action._choices_actions  # noqa: SLF001
        }
        for name, subparser in action.choices.items():
            commands.extend(_walk(subparser, help_by_name.get(name, "")))
    return commands


def _cli_section() -> str:
    from verifier.runtime.public_cli import build_parser

    blocks: list[str] = []
    for command in _walk(build_parser()):
        prog = str(command["prog"])
        anchor = "cli-" + prog.replace(" ", "-")
        rows = ""
        for argument in command["arguments"]:  # type: ignore[union-attr]
            detail = " ".join(
                part
                for part in (
                    argument["help"],
                    f"({argument['choices']})" if argument["choices"] else "",
                    f"[default: {argument['default']}]" if argument["default"] else "",
                )
                if part
            )
            rows += (
                f"<tr><td><code>{_esc(argument['name'])}</code></td>"
                f"<td>{_esc(argument['kind'])}</td>"
                f"<td>{_esc(detail)}</td></tr>\n"
            )
        table = (
            "<table><thead><tr><th>Argument</th><th>Kind</th><th>Meaning</th></tr></thead>"
            f"<tbody>\n{rows}</tbody></table>"
            if rows
            else '<p class="ref-none">No arguments; this command only groups subcommands.</p>'
        )
        help_text = str(command["help"]) or "Subcommand group."
        blocks.append(
            f'<article class="ref-item" id="{_esc(anchor)}">\n'
            f"<h3><code>{_esc(prog)}</code></h3>\n"
            f'<p class="ref-help">{_esc(help_text)}</p>\n'
            f"{table}\n</article>"
        )
    return "\n".join(blocks)


def _api_section() -> str:
    package = importlib.import_module("verifier")
    blocks: list[str] = []
    for name in sorted(package.__all__):
        value = getattr(package, name)
        module_name = value.__module__
        if inspect.isclass(value):
            kind = "enum" if issubclass(value, enum.Enum) else "class"
        elif inspect.isfunction(value):
            kind = "function"
        else:
            kind = type(value).__name__
        signature = ""
        if kind != "enum":
            try:
                signature = f"{name}{inspect.signature(value)}"
            except (TypeError, ValueError):
                signature = name
        members = ""
        if kind == "enum":
            values = ", ".join(member.name for member in value)
            members = f'<p class="ref-help">Members: <code>{_esc(values)}</code></p>'
        elif kind == "class":
            rows = ""
            for member_name, member in sorted(inspect.getmembers(value, inspect.isfunction)):
                if member_name.startswith("_"):
                    continue
                try:
                    member_signature = f"{member_name}{inspect.signature(member)}"
                except (TypeError, ValueError):
                    member_signature = member_name
                rows += (
                    f"<tr><td><code>{_esc(member_signature)}</code></td>"
                    f"<td>{_esc(_summary(member))}</td></tr>\n"
                )
            if rows:
                members = (
                    "<table><thead><tr><th>Method</th><th>Summary</th></tr></thead>"
                    f"<tbody>\n{rows}</tbody></table>"
                )
        # Undocumented enums inherit either the default Enum summary or a
        # version-specific builtin ``str`` docstring. Publish neither as VSTD prose.
        summary = _summary(value)
        if kind == "enum" and (
            not summary or summary == "An enumeration." or summary.startswith("str(")
        ):
            summary = "Enumeration of the exported values."
        if not summary or summary.startswith(f"{name}("):
            # A dataclass with no docstring of its own repeats its signature; that is
            # not documentation, so say so instead of publishing the repetition.
            summary = (
                "No docstring is declared for this export; the signature above is its "
                "whole declared surface."
            )
        signature_html = (
            f'<pre class="ref-signature"><code>{_esc(signature)}</code></pre>\n'
            if signature
            else ""
        )
        blocks.append(
            f'<article class="ref-item" id="api-{_esc(name)}">\n'
            f'<h3><code>{_esc(name)}</code> <span class="ref-tag">{_esc(kind)}</span></h3>\n'
            + signature_html
            + f'<p class="ref-help">{_esc(summary)}</p>\n'
            f'<p class="ref-source">Defined in <a href="{_source_link(module_name)}">'
            f"<code>{_esc(module_name)}</code></a></p>\n"
            f"{members}\n</article>"
        )
    return "\n".join(blocks)


def _pipeline_section() -> str:
    rows = ""
    for command, description, targets in PIPELINE:
        links = []
        for target in targets:
            _, module_name = _resolve(target)
            links.append(f'<a href="{_source_link(module_name)}"><code>{_esc(target)}</code></a>')
        rows += (
            f"<tr><td><code>{_esc(command)}</code></td><td>{_esc(description)}</td>"
            f"<td>{'<br>'.join(links)}</td></tr>\n"
        )
    return (
        "<table><thead><tr><th>Command</th><th>What it does</th>"
        f"<th>Implementation entry points</th></tr></thead><tbody>\n{rows}</tbody></table>"
    )


def _grid_rows(object_name: str):
    """Obligations of one object, its identifier prefix, and its dependency index."""
    from verifier.core.profile_obligations import (
        BY_ID, DOMAIN_BY_ID, DOMAIN_OBLIGATIONS, GRAPH_BY_ID, GRAPH_OBLIGATIONS,
        OBLIGATIONS,
    )
    if object_name == "VSTD":
        return list(OBLIGATIONS), "VSTD", BY_ID
    if object_name == "GRAPH":
        return list(GRAPH_OBLIGATIONS), "VSTD-Graph", GRAPH_BY_ID
    return ([o for o in DOMAIN_OBLIGATIONS if o.object_name == object_name],
            f"VSTD-{object_name}", DOMAIN_BY_ID)


def _profile(object_name: str, tier: int):
    """Rungs `.1`..`.i` of one profile, plus the obligations above that depth.

    `m` is a depth, so reaching `.m` clears every obligation whose longest chain
    of prerequisites is exactly `m` -- which may be several at once, and need not
    be the one whose index is `m`. Anything deeper than the profile's own depth
    cannot be reached at all; it is catalogued and nameable, never clearable.
    """
    rows, prefix, index = _grid_rows(object_name)
    memo: dict[str, int] = {}

    def depth(oid: str) -> int:
        if oid not in memo:
            memo[oid] = 1 + max((depth(x) for x in index[oid].depends_on), default=0)
        return memo[oid]

    here = [o for o in rows if o.profile == tier]
    top = max(depth(o.id) for o in here)
    ladder = [[o for o in here if depth(o.id) == m] for m in range(1, top + 1)]
    return prefix, ladder, [o for o in here if depth(o.id) > top], len(here)


def _rung_cell(object_name: str, tier: int) -> str:
    prefix, ladder, beyond, count = _profile(object_name, tier)
    top = len(ladder)
    span = f"{tier}.1" if top == 1 else f"{tier}.1&ndash;{tier}.{top}"
    lines = "".join(
        f"<div><b>{prefix}-{tier}.{m}</b> &middot; "
        + _esc(", ".join(o.name for o in group)) + "</div>"
        for m, group in enumerate(ladder, 1))
    if count > top:
        many = count - top > 1
        lines += (f'<span class="unreached">{count - top} further '
                  f"obligation{'s' if many else ''} catalogued in this profile "
                  f"{'sit' if many else 'sits'} above its depth: nameable, never "
                  "reachable as an <code>m</code>.</span>")
    return (f'<span class="rung" tabindex="0">{span}'
            f'<span class="rung-card" role="note">{lines}</span></span>')


def _grid_section() -> str:
    """The twelve objects by five tiers, read out of the live catalogues."""
    from verifier.core.profile_obligations import DOMAIN_OBJECTS, tier_depth

    objects = ["VSTD", "GRAPH", *DOMAIN_OBJECTS]
    head = ("<thead><tr><th>Certificate stem</th>"
            + "".join(f"<th>{t}</th>" for t in range(1, 6))
            + "<th>rungs</th><th>mechanized</th></tr></thead>")
    body: list[str] = []
    rungs = catalogued = 0
    for name in objects:
        cells: list[str] = []
        total = 0
        done = held = 0
        for tier in range(1, 6):
            prefix, ladder, _, count = _profile(name, tier)
            total += len(ladder)
            catalogued += count
            cell = _rung_cell(name, tier)
            if name not in ("VSTD", "GRAPH"):
                from verifier.core.profile_obligations import DOMAIN_OBLIGATIONS
                here = [o for o in DOMAIN_OBLIGATIONS
                        if o.object_name == name and o.profile == tier]
                mechanized = sum(1 for o in here if o.mechanized)
                done += mechanized
                held += len(here)
                style = "done" if mechanized else "bare"
                cell += (f' <span class="{style}">{mechanized}</span>'
                         f'<span class="of">/{len(here)}</span>')
                assert len(ladder) == tier_depth(name, tier)
            cells.append(f"<td>{cell}</td>")
        rungs += total
        stem = f'<code>{_esc(prefix)}-</code>'
        share = "n/a" if name in ("VSTD", "GRAPH") else f"{done}/{held}"
        body.append(f'<tr><td>{stem}</td>{"".join(cells)}'
                    f'<td class="depth">{total}</td><td>{share}</td></tr>')
    caption = (f"<p class=\"ref-help\">{rungs} rungs over sixty profiles; "
               f"{catalogued - rungs} of {catalogued} catalogued obligations sit above "
               "their profile&rsquo;s depth and cannot be reached as an "
               "<code>m</code>.</p>")
    return (f'<table>{head}<tbody>{"".join(body)}</tbody></table>{caption}')


def _source_coordinate(version: str, changelog: str) -> str:
    """Describe whether the package coordinate still carries unreleased changes."""

    unreleased = re.search(
        r"^## Unreleased\s*(.*?)(?=^## |\Z)",
        changelog,
        re.MULTILINE | re.DOTALL,
    )
    released = re.search(
        rf"^## {re.escape(version)} - \d{{4}}-\d{{2}}-\d{{2}}$",
        changelog,
        re.MULTILINE,
    )
    if released is not None and unreleased is not None and not unreleased.group(1).strip():
        return f"RELEASED SOURCE · package version {version}"
    return f"UNRELEASED SOURCE · base package version {version}"


def render() -> str:
    package = importlib.import_module("verifier")
    version = package.__version__
    standard = package.__standard__
    standard_status = package.__standard_status__
    source_coordinate = _source_coordinate(
        version,
        (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="Generated reference for the Verifier Standard (VSTD).">
  <meta property="og:title" content="VSTD command-line and Python reference">
  <meta property="og:description" content="Generated command-line and Python application programming interface reference for the Verifier Standard.">
  <meta property="og:image" content="https://verifier-standard.com/assets/vstd-overview.png">
  <meta property="og:type" content="website">
  <meta property="og:url" content="https://verifier-standard.com/reference.html">
  <title>VSTD docs &mdash; command-line interface (CLI) and application programming interface (API) reference</title>
  <link rel="canonical" href="https://verifier-standard.com/reference.html">
  <link rel="icon" href="assets/vstd-overview.svg" type="image/svg+xml">
  <link rel="stylesheet" href="assets/site.css">
</head>
<body>
  <a class="skip-link" href="#top">Skip to content</a>
  <header class="wrap">
    <nav aria-label="Primary">
      <a class="brand" href="index.html">VSTD</a>
      <div class="links">
        <a href="index.html">Overview</a>
        <a href="guides.html">Guides</a>
        <a href="reference.html" aria-current="page">Reference</a>
        <a href="https://verifier-standard.com/components/">Components</a>
        <a href="https://github.com/TimeLordRaps/verifier#30-60-second-demonstration">Demo</a>
        <a href="standard/">Standard</a>
        <a href="experiments/">Experiments</a>
        <a href="project/ROADMAP.html">Project</a>
        <a href="https://github.com/TimeLordRaps/verifier">GitHub</a>
      </div>
    </nav>
  </header>

  <main id="top">
    <div class="wrap ref-hero">
      <div class="eyebrow">Reference &middot; {_esc(source_coordinate)} &middot; {_esc(standard)} {_esc(standard_status)}</div>
      <h1>Inspect the whole pipeline.</h1>
      <p class="terms"><strong>Terms used below:</strong> hash-based message authentication
      code (HMAC); International Organization for Standardization (ISO); JavaScript Object
      Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256); and YAML Ain't Markup Language
      (YAML).</p>
      <p class="lead">Every command, argument, top-level export, and listed dispatch edge below
      is read out of the installed package when this page is built, by
      <code>scripts/build_reference.py</code>, and the presentation tests fail closed when the
      committed page drifts &mdash; so it cannot describe behaviour the implementation no
      longer has.</p>
      <p class="status">This page states the declared public surface of one implementation. It
      does not establish that any individual claim checked by these commands is true, nor that
      an external implementation exists.</p>
      <div class="actions">
        <a class="button primary" href="#grid">Meta-tier grid</a>
        <a class="button" href="#pipeline">Pipeline map</a>
        <a class="button" href="#cli">CLI reference</a>
        <a class="button" href="#api">API reference</a>
        <a class="button" href="#wire">Wire and schemas</a>
      </div>
    </div>

    <section id="grid">
      <div class="wrap">
        <div class="eyebrow">Grid</div>
        <h2>Twelve objects, five tiers, and the rungs inside each.</h2>
        <p class="section-lead">A grounded certificate does not name a cell of this grid; it
        names a position inside one, <code>VSTD-&lt;object&gt;-&lt;tier&gt;.&lt;m&gt;</code>,
        where <code>m</code> is the depth of complete modules represented. Every interval
        below is the range of <code>m</code> that profile can actually reach &mdash;
        <strong>hover or focus it to read the short name of every grounding certificate on
        the way up</strong>. The second figure in each cell is how many of that profile&rsquo;s
        obligations a mechanism establishes today; the rest are reported
        <code>UNKNOWN</code>, never absent and never passed.</p>
        <div class="tier-grid">{_grid_section()}</div>
        <p class="status">The two specification axes carry no domain adapter by construction
        and show no mechanized count. Depths, names, and counts on this table are read out of
        <a href="{SOURCE_BASE}src/verifier/core/profile_obligations.py"><code>verifier.core.profile_obligations</code></a>
        when the page is built, so the grid cannot describe a catalogue the implementation no
        longer has.</p>
      </div>
    </section>

    <section id="pipeline">
      <div class="wrap">
        <div class="eyebrow">Pipeline</div>
        <h2>Command to implementation, without a gap.</h2>
        <p class="section-lead">Each entry point below is imported while this page is built. A
        rename, move, or deletion fails the build instead of publishing a stale map.</p>
        <div class="ref-table">{_pipeline_section()}</div>
      </div>
    </section>

    <section id="cli">
      <div class="wrap">
        <div class="eyebrow">CLI</div>
        <h2>The <code>vstd</code> command reference.</h2>
        <p class="section-lead">Extracted from the live argument parser in
        <a href="{SOURCE_BASE}src/verifier/runtime/public_cli.py"><code>verifier.runtime.public_cli</code></a>.
        <code>vstd</code> is the canonical cross-platform command; <code>verifier</code> is
        retained as an alias only on platforms where it is unambiguous.</p>
        <div class="ref-list">{_cli_section()}</div>
      </div>
    </section>

    <section id="api">
      <div class="wrap">
        <div class="eyebrow">API</div>
        <h2>Top-level Python exports.</h2>
        <p class="section-lead">The names in <code>verifier.__all__</code>, with their live
        signatures and declared docstrings, are the supported runtime surface under the
        <a href="{SOURCE_BASE}docs/API_STABILITY.md">Python API stability policy</a>.
        Subpackage imports are internal unless a published policy names them.</p>
        <div class="ref-list">{_api_section()}</div>
      </div>
    </section>

    <section id="wire">
      <div class="wrap">
        <div class="eyebrow">Wire</div>
        <h2>Canonical schemas and identifiers.</h2>
        <p class="section-lead">Receipt schemas are served from this site at their canonical
        <code>$id</code> routes, and their serialized `schema_version` identifiers are listed in the
        standard.</p>
        <div class="actions">
          <a class="button" href="standard/WIRE_IDENTIFIERS.html">Wire identifiers</a>
          <a class="button" href="{SOURCE_BASE}receipts/schema">Schema sources</a>
          <a class="button" href="docs/QUICKSTART.html">Quickstart</a>
          <a class="button" href="docs/CLAIMS_AND_LIMITS.html">Claim limits</a>
        </div>
      </div>
    </section>
  </main>

  <footer><div class="wrap">VSTD &middot; Apache-2.0 &middot; Reference generated from the implementation by <code>scripts/build_reference.py</code>.</div></footer>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail instead of writing when the committed page is out of date.",
    )
    args = parser.parse_args(argv)
    rendered = render().encode("utf-8")
    if args.check:
        current = OUTPUT.read_bytes() if OUTPUT.exists() else b""
        if current != rendered:
            print(
                "[REFERENCE DRIFT] docs/reference.html is stale; "
                "run python scripts/build_reference.py",
                file=sys.stderr,
            )
            return 1
        print("[REFERENCE OK] docs/reference.html matches the implementation")
        return 0
    OUTPUT.write_bytes(rendered)
    print(f"[REFERENCE OK] wrote {OUTPUT.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
