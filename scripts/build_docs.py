#!/usr/bin/env python3
"""Render repository Markdown into the navigable GitHub Pages documentation site.

The repository Markdown remains authoritative.  This builder changes presentation and
links only; it does not maintain a second hand-edited copy of any specification or guide.
"""

from __future__ import annotations

from dataclasses import dataclass
import html
import os
from pathlib import Path, PurePosixPath
import re
from typing import Iterable
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
CANONICAL_BASE = "https://timelordraps.github.io/verifier/"
SOURCE_BASE = "https://github.com/TimeLordRaps/verifier/blob/main/"
TREE_BASE = "https://github.com/TimeLordRaps/verifier/tree/main/"


@dataclass(frozen=True)
class Document:
    source: Path
    route: PurePosixPath
    group: str
    title: str


def _first_heading(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^#\s+(.+?)\s*$", line)
        if match:
            return re.sub(r"[`*_]", "", match.group(1)).strip()
    return path.stem.replace("_", " ").replace("-", " ")


def _standard_sort(path: Path) -> tuple[int, int, str]:
    name = path.stem
    if name == "LADDER":
        return (0, 0, name)
    object_match = re.fullmatch(r"VSTD-(\d+)", name)
    if object_match:
        return (1, int(object_match.group(1)), name)
    graph_match = re.fullmatch(r"VSTD-Graph-(\d+)", name)
    if graph_match:
        return (2, int(graph_match.group(1)), name)
    if name == "WIRE_IDENTIFIERS":
        return (3, 0, name)
    return (4, 0, name)


def documents() -> tuple[Document, ...]:
    """Return every Markdown source that is intentionally rendered on the site."""

    found: list[Document] = []
    standards = sorted((ROOT / "standard").glob("*.md"), key=_standard_sort)
    for source in standards:
        route = (
            PurePosixPath("standard/index.html")
            if source.name == "LADDER.md"
            else PurePosixPath("standard") / f"{source.stem}.html"
        )
        found.append(Document(source, route, "Normative specifications", _first_heading(source)))

    guides = sorted((ROOT / "docs").rglob("*.md"))
    for source in guides:
        relative = source.relative_to(ROOT).with_suffix(".html")
        group = "Guides and concepts"
        if "profiles" in relative.parts or "layers" in relative.parts:
            group = "Profiles and interoperability"
        found.append(
            Document(
                source,
                PurePosixPath(relative.as_posix()),
                group,
                _first_heading(source),
            )
        )

    project_names = (
        "README.md",
        "ROADMAP.md",
        "GOVERNANCE.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "RELEASING.md",
        "CODE_OF_CONDUCT.md",
        "CHANGELOG.md",
    )
    for name in project_names:
        source = ROOT / name
        if source.is_file():
            found.append(
                Document(
                    source,
                    PurePosixPath("project") / f"{source.stem}.html",
                    "Project",
                    _first_heading(source),
                )
            )
    return tuple(found)


def _slug(value: str) -> str:
    plain = re.sub(r"<[^>]*>", "", value)
    plain = re.sub(r"[`*_~]", "", plain).lower()
    plain = re.sub(r"[^a-z0-9\s-]", "", plain)
    return re.sub(r"[-\s]+", "-", plain).strip("-") or "section"


def _relative_link(source_route: PurePosixPath, target_route: PurePosixPath) -> str:
    return PurePosixPath(
        os.path.relpath(target_route.as_posix(), source_route.parent.as_posix()).replace("\\", "/")
    ).as_posix()


class MarkdownRenderer:
    """Small deterministic renderer for the Markdown constructs used in this repository."""

    FENCE = re.compile(r"^\s*(```+|~~~+)\s*([^\s`]*)\s*$")
    HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
    LIST_ITEM = re.compile(r"^(\s*)([-+*]|\d+[.)])\s+(.+)$")
    TABLE_RULE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$")
    HORIZONTAL_RULE = re.compile(r"^\s*(?:-{3,}|\*\s*\*\s*\*|_{3,})\s*$")
    INLINE_CODE = re.compile(r"`([^`]+)`")
    INLINE_MATH = re.compile(r"(?<!\\)\$([^$\n]+)\$")
    IMAGE = re.compile(r"!\[([^]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
    LINK = re.compile(r"\[([^]]+)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")

    def __init__(
        self,
        source: Path,
        route: PurePosixPath,
        route_map: dict[Path, PurePosixPath],
    ) -> None:
        self.source = source.resolve()
        self.route = route
        self.route_map = route_map
        self.heading_counts: dict[str, int] = {}

    def _target(self, raw: str, *, image: bool = False) -> str:
        if raw.startswith(("#", "http://", "https://", "mailto:", "data:")):
            return raw
        target_text, separator, fragment = raw.partition("#")
        resolved = (self.source.parent / target_text).resolve()
        if resolved in self.route_map:
            rewritten = _relative_link(self.route, self.route_map[resolved])
        else:
            try:
                relative = resolved.relative_to(ROOT)
            except ValueError:
                return raw
            parts = relative.parts
            if parts[:2] == ("docs", "assets"):
                asset_route = PurePosixPath(*parts[1:])
                rewritten = _relative_link(self.route, asset_route)
            elif parts[:2] == ("receipts", "schema") and resolved.is_file():
                rewritten = _relative_link(
                    self.route, PurePosixPath("schemas") / relative.name
                )
            else:
                encoded = "/".join(quote(part) for part in relative.parts)
                rewritten = (TREE_BASE if resolved.is_dir() else SOURCE_BASE) + encoded
        if separator and fragment:
            rewritten += "#" + quote(fragment, safe="-._~")
        return rewritten

    def inline(self, value: str) -> str:
        tokens: list[str] = []

        def token(rendered: str) -> str:
            marker = f"\x00{len(tokens)}\x00"
            tokens.append(rendered)
            return marker

        value = self.INLINE_CODE.sub(
            lambda match: token(f"<code>{html.escape(match.group(1))}</code>"), value
        )
        value = self.INLINE_MATH.sub(
            lambda match: token(
                f'<span class="math" aria-label="mathematical expression">'
                f"{html.escape(match.group(1))}</span>"
            ),
            value,
        )
        value = self.IMAGE.sub(
            lambda match: token(
                f'<img src="{html.escape(self._target(match.group(2), image=True), quote=True)}" '
                f'alt="{html.escape(match.group(1), quote=True)}">'
            ),
            value,
        )
        value = self.LINK.sub(
            lambda match: token(
                f'<a href="{html.escape(self._target(match.group(2)), quote=True)}">'
                f"{self.inline(match.group(1))}</a>"
            ),
            value,
        )
        value = html.escape(value, quote=False)
        value = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", value)
        value = re.sub(r"__([^_]+)__", r"<strong>\1</strong>", value)
        value = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", value)
        value = re.sub(r"(?<!_)_([^_]+)_(?!_)", r"<em>\1</em>", value)
        value = re.sub(r"~~([^~]+)~~", r"<del>\1</del>", value)
        value = re.sub(
            r"&lt;(https?://[^&]+)&gt;",
            lambda match: f'<a href="{match.group(1)}">{match.group(1)}</a>',
            value,
        )
        for index, rendered in enumerate(tokens):
            value = value.replace(f"\x00{index}\x00", rendered)
        return value

    @staticmethod
    def _table_cells(line: str) -> list[str]:
        stripped = line.strip().strip("|")
        cells = re.split(r"(?<!\\)\|", stripped)
        return [cell.strip().replace("\\|", "|") for cell in cells]

    def _render_table(self, lines: list[str], index: int) -> tuple[str, int]:
        headings = self._table_cells(lines[index])
        index += 2
        rows: list[list[str]] = []
        while index < len(lines) and "|" in lines[index] and lines[index].strip():
            rows.append(self._table_cells(lines[index]))
            index += 1
        head = "".join(f"<th>{self.inline(cell)}</th>" for cell in headings)
        body = ""
        for row in rows:
            padded = row + [""] * max(0, len(headings) - len(row))
            body += "<tr>" + "".join(
                f"<td>{self.inline(cell)}</td>" for cell in padded[: len(headings)]
            ) + "</tr>\n"
        return (
            '<div class="doc-table"><table><thead><tr>'
            + head
            + "</tr></thead><tbody>\n"
            + body
            + "</tbody></table></div>",
            index,
        )

    def _render_list(self, lines: list[str], index: int) -> tuple[str, int]:
        first = self.LIST_ITEM.match(lines[index])
        assert first is not None
        base_indent = len(first.group(1).replace("\t", "    "))
        ordered = first.group(2)[0].isdigit()
        tag = "ol" if ordered else "ul"
        items: list[str] = []
        while index < len(lines):
            match = self.LIST_ITEM.match(lines[index])
            if match is None:
                break
            indent = len(match.group(1).replace("\t", "    "))
            is_ordered = match.group(2)[0].isdigit()
            if indent != base_indent or is_ordered != ordered:
                break
            parts = [match.group(3).strip()]
            nested: list[str] = []
            index += 1
            while index < len(lines):
                next_match = self.LIST_ITEM.match(lines[index])
                if next_match:
                    next_indent = len(next_match.group(1).replace("\t", "    "))
                    next_ordered = next_match.group(2)[0].isdigit()
                    if next_indent == base_indent and next_ordered == ordered:
                        break
                    if next_indent <= base_indent:
                        break
                    child, index = self._render_list(lines, index)
                    nested.append(child)
                    continue
                if lines[index].strip() and (
                    len(lines[index]) - len(lines[index].lstrip()) > base_indent
                ):
                    parts.append(lines[index].strip())
                    index += 1
                    continue
                break
            items.append(self.inline(" ".join(parts)) + "".join(nested))
        return (
            f"<{tag}>" + "".join(f"<li>{item}</li>" for item in items) + f"</{tag}>",
            index,
        )

    def render(self, markdown: str) -> str:
        lines = markdown.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        output: list[str] = []
        paragraph: list[str] = []

        def flush_paragraph() -> None:
            if paragraph:
                joined = " ".join(part.strip() for part in paragraph)
                output.append(f"<p>{self.inline(joined)}</p>")
                paragraph.clear()

        index = 0
        while index < len(lines):
            line = lines[index]
            display_math = re.match(r"^\s*\$\$(.+)\$\$\s*$", line)
            if display_math:
                flush_paragraph()
                output.append(
                    '<div class="math-block" aria-label="mathematical expression">'
                    + html.escape(display_math.group(1).strip())
                    + "</div>"
                )
                index += 1
                continue
            fence = self.FENCE.match(line)
            if fence:
                flush_paragraph()
                marker, language = fence.groups()
                index += 1
                code: list[str] = []
                while index < len(lines) and not lines[index].lstrip().startswith(marker[:3]):
                    code.append(lines[index])
                    index += 1
                if index < len(lines):
                    index += 1
                language_class = (
                    f' class="language-{html.escape(language, quote=True)}"' if language else ""
                )
                output.append(
                    f"<pre><code{language_class}>{html.escape(chr(10).join(code))}</code></pre>"
                )
                continue
            heading = self.HEADING.match(line)
            if heading:
                flush_paragraph()
                level = len(heading.group(1))
                text = heading.group(2)
                anchor = _slug(text)
                count = self.heading_counts.get(anchor, 0)
                self.heading_counts[anchor] = count + 1
                if count:
                    anchor = f"{anchor}-{count}"
                output.append(
                    f'<h{level} id="{anchor}">{self.inline(text)}'
                    f'<a class="heading-anchor" href="#{anchor}" aria-label="Link to this section">#</a>'
                    f"</h{level}>"
                )
                index += 1
                continue
            if (
                index + 1 < len(lines)
                and "|" in line
                and self.TABLE_RULE.match(lines[index + 1])
            ):
                flush_paragraph()
                table, index = self._render_table(lines, index)
                output.append(table)
                continue
            if self.LIST_ITEM.match(line):
                flush_paragraph()
                rendered_list, index = self._render_list(lines, index)
                output.append(rendered_list)
                continue
            if line.lstrip().startswith(">"):
                flush_paragraph()
                quote_lines: list[str] = []
                while index < len(lines) and lines[index].lstrip().startswith(">"):
                    quote_lines.append(re.sub(r"^\s*>\s?", "", lines[index]))
                    index += 1
                quoted = MarkdownRenderer(self.source, self.route, self.route_map).render(
                    "\n".join(quote_lines)
                )
                output.append(f"<blockquote>{quoted}</blockquote>")
                continue
            if self.HORIZONTAL_RULE.match(line):
                flush_paragraph()
                output.append("<hr>")
                index += 1
                continue
            if line.startswith("    "):
                flush_paragraph()
                code = []
                while index < len(lines) and (lines[index].startswith("    ") or not lines[index]):
                    code.append(lines[index][4:] if lines[index].startswith("    ") else "")
                    index += 1
                output.append(f"<pre><code>{html.escape(chr(10).join(code).rstrip())}</code></pre>")
                continue
            if re.match(r"^\s*<img\s", line, re.IGNORECASE):
                flush_paragraph()
                src_match = re.search(r'\bsrc=["\']([^"\']+)["\']', line, re.IGNORECASE)
                alt_match = re.search(r'\balt=["\']([^"\']*)["\']', line, re.IGNORECASE)
                if src_match:
                    src = self._target(src_match.group(1), image=True)
                    alt = alt_match.group(1) if alt_match else ""
                    output.append(
                        f'<p class="doc-image"><img src="{html.escape(src, quote=True)}" '
                        f'alt="{html.escape(alt, quote=True)}"></p>'
                    )
                index += 1
                continue
            if re.match(r"^\s*</?div(?:\s[^>]*)?>\s*$", line, re.IGNORECASE):
                flush_paragraph()
                index += 1
                continue
            if not line.strip():
                flush_paragraph()
                index += 1
                continue
            paragraph.append(line)
            index += 1
        flush_paragraph()
        return "\n".join(output)


def _canonical(route: PurePosixPath) -> str:
    value = route.as_posix()
    if value.endswith("/index.html"):
        value = value[: -len("index.html")]
    return CANONICAL_BASE + value


def _top_navigation(route: PurePosixPath, *, current: str) -> str:
    prefix = _relative_link(route, PurePosixPath("index.html"))
    root = prefix.removesuffix("index.html")
    links = (
        ("Overview", root + "index.html", "overview"),
        ("Docs", root + "docs/", "docs"),
        ("Reference", root + "reference.html", "reference"),
        ("Demo", "https://github.com/TimeLordRaps/verifier#see-it-fail-correctly", "demo"),
        ("Standard", root + "standard/", "standard"),
        ("Roadmap", root + "project/ROADMAP.html", "roadmap"),
        ("GitHub", "https://github.com/TimeLordRaps/verifier", "github"),
    )
    rendered = []
    for label, target, key in links:
        marker = ' aria-current="page"' if key == current else ""
        rendered.append(f'<a href="{target}"{marker}>{label}</a>')
    return (
        '<header class="wrap"><nav aria-label="Primary">'
        f'<a class="brand" href="{root}index.html">VSTD</a>'
        f'<div class="links">{"".join(rendered)}</div></nav></header>'
    )


def _sidebar(current: Document, all_documents: Iterable[Document]) -> str:
    groups: dict[str, list[Document]] = {}
    for document in all_documents:
        groups.setdefault(document.group, []).append(document)
    sections: list[str] = []
    for group, entries in groups.items():
        links = []
        for document in entries:
            target = _relative_link(current.route, document.route)
            marker = ' aria-current="page"' if document.route == current.route else ""
            links.append(
                f'<li><a href="{target}"{marker}>{html.escape(document.title)}</a></li>'
            )
        sections.append(
            f'<section><h2>{html.escape(group)}</h2><ul>{"".join(links)}</ul></section>'
        )
    return (
        '<aside class="doc-sidebar" aria-label="Documentation sections" tabindex="0">'
        + "".join(sections)
        + "</aside>"
    )


def render_document(document: Document, all_documents: tuple[Document, ...]) -> str:
    route_map = {item.source.resolve(): item.route for item in all_documents}
    markdown = document.source.read_text(encoding="utf-8")
    content = MarkdownRenderer(document.source, document.route, route_map).render(markdown)
    source_relative = document.source.relative_to(ROOT).as_posix()
    source_link = SOURCE_BASE + "/".join(quote(part) for part in source_relative.split("/"))
    current = "standard" if document.group == "Normative specifications" else "docs"
    if document.source.name == "ROADMAP.md":
        current = "roadmap"
    status = (
        "Normative source"
        if document.group == "Normative specifications"
        else "Maintained repository documentation"
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="{html.escape(document.title, quote=True)} — Verifier Standard documentation.">
  <meta property="og:title" content="{html.escape(document.title, quote=True)} — VSTD">
  <meta property="og:type" content="article">
  <meta property="og:url" content="{_canonical(document.route)}">
  <title>{html.escape(document.title)} &mdash; VSTD documentation</title>
  <link rel="canonical" href="{_canonical(document.route)}">
  <link rel="stylesheet" href="{_relative_link(document.route, PurePosixPath('assets/site.css'))}">
</head>
<body>
  <a class="skip-link" href="#document">Skip to documentation</a>
  {_top_navigation(document.route, current=current)}
  <main class="wrap doc-shell" id="document">
    {_sidebar(document, all_documents)}
    <article class="doc-content">
      <div class="doc-coordinate"><span>{status}</span><a href="{source_link}">View source on GitHub</a></div>
      <p class="doc-boundary">Rendered from <code>{html.escape(source_relative)}</code> at build time. The repository source controls if this presentation differs.</p>
      {content}
    </article>
  </main>
  <footer><div class="wrap">VSTD &middot; Apache-2.0 &middot; Maintainer-led alpha &middot; No standards-body endorsement claimed.</div></footer>
</body>
</html>
"""


def render_index(all_documents: tuple[Document, ...]) -> str:
    route = PurePosixPath("docs/index.html")
    groups: dict[str, list[Document]] = {}
    for document in all_documents:
        groups.setdefault(document.group, []).append(document)
    cards = []
    descriptions = {
        "Normative specifications": "Numbering, layer requirements, wire identifiers, and draft surfaces.",
        "Guides and concepts": "Start here for installation, claim boundaries, and ecosystem orientation.",
        "Profiles and interoperability": "Scoped profiles, integration guidance, references, and threat models.",
        "Project": "Roadmap, governance, contribution, security, release, and change history.",
    }
    for group, entries in groups.items():
        links = "".join(
            f'<li><a href="{_relative_link(route, document.route)}">'
            f"{html.escape(document.title)}</a></li>"
            for document in entries
        )
        cards.append(
            f'<article class="guide-card"><h2>{html.escape(group)}</h2>'
            f'<p>{html.escape(descriptions[group])}</p><ul>{links}</ul></article>'
        )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="Navigable Verifier Standard specifications, guides, reference, and project documentation.">
  <meta property="og:title" content="VSTD documentation">
  <meta property="og:type" content="website">
  <meta property="og:url" content="{CANONICAL_BASE}docs/">
  <title>Documentation &mdash; VSTD</title>
  <link rel="canonical" href="{CANONICAL_BASE}docs/">
  <link rel="stylesheet" href="../assets/site.css">
</head>
<body>
  <a class="skip-link" href="#documentation">Skip to documentation</a>
  {_top_navigation(route, current='docs')}
  <main id="documentation">
    <div class="wrap ref-hero">
      <div class="eyebrow">Public documentation</div>
      <h1>Read VSTD without leaving VSTD.</h1>
      <p class="lead">Specifications, guides, profiles, and project controls are rendered from
      their repository Markdown at build time, with shared navigation and source links.</p>
      <p class="status">Rendering does not upgrade status or create a second specification.
      Normative ownership remains in <code>standard/</code>; each page links its controlling source.</p>
    </div>
    <section class="wrap guide-grid" aria-label="Documentation index">{"".join(cards)}</section>
  </main>
  <footer><div class="wrap">VSTD &middot; Apache-2.0 &middot; Maintainer-led alpha &middot; No standards-body endorsement claimed.</div></footer>
</body>
</html>
"""


def build(output: Path) -> tuple[Path, ...]:
    """Render the documentation into an existing Pages output directory."""

    output = output.resolve()
    if not output.is_dir():
        raise ValueError(f"documentation output directory does not exist: {output}")
    all_documents = documents()
    written: list[Path] = []
    targets = [output / Path(document.route.as_posix()) for document in all_documents]
    targets.append(output / "docs/index.html")
    existing = [target for target in targets if target.exists()]
    if existing:
        names = ", ".join(target.relative_to(output).as_posix() for target in existing[:3])
        raise ValueError(f"refusing to overwrite generated documentation: {names}")
    for document, target in zip(all_documents, targets):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            render_document(document, all_documents), encoding="utf-8", newline="\n"
        )
        written.append(target)
    index = output / "docs/index.html"
    index.parent.mkdir(parents=True, exist_ok=True)
    index.write_text(render_index(all_documents), encoding="utf-8", newline="\n")
    written.append(index)
    return tuple(written)


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    written = build(args.output)
    print(f"[DOCS OK] rendered {len(written)} navigable pages")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
