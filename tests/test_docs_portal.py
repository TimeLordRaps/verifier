"""Terminology: application programming interface (API); Hypertext Markup Language (HTML);
JavaScript Object Notation (JSON); uniform resource locator (URL);
Unicode Transformation Format, 8-bit (UTF-8); Verifier Standard (VSTD).

Validate assembled navigation, release boundaries and source-preserving presentation.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
import verifier as verifier_package
from scripts import build_docs_portal as PORTAL

ROOT = Path(__file__).resolve().parents[1]


def test_home_renderer_consumes_exact_source_binding_and_all_tokens() -> None:
    for stable in (False, True):
        rendered = PORTAL.home(stable)
        assert "vstd-template-binding" not in rendered
        assert "{{" not in rendered and "{%" not in rendered and "<%" not in rendered


def test_repository_checks_fetch_the_pinned_documentation_release() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    fetches = re.findall(r"git fetch --no-tags --depth=1 origin (\S+)", workflow)
    assert fetches, "Shallow hosted checkouts need the pinned documentation release"
    expected = f"refs/tags/{PORTAL.RELEASE_TAG}:refs/tags/{PORTAL.RELEASE_TAG}"
    assert all(refspec == expected for refspec in fetches)


class Page(HTMLParser):
    def __init__(self, content: str) -> None:
        super().__init__()
        self.ids: list[str] = []
        self.links: list[str] = []
        self.canonical: str | None = None
        self.feed(content)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if values.get("id"):
            self.ids.append(str(values["id"]))
        if tag == "a" and values.get("href"):
            self.links.append(str(values["href"]))
        if tag in {"img", "script"} and values.get("src"):
            self.links.append(str(values["src"]))
        if tag == "link" and values.get("href"):
            if values.get("rel") == "canonical":
                self.canonical = values["href"]
            else:
                self.links.append(str(values["href"]))


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Path:
    output = tmp_path_factory.mktemp("portal") / "site"
    PORTAL.build(output)
    return output


def test_assembled_links_assets_and_anchors_resolve(site: Path) -> None:
    parsed = {path.resolve(): Page(path.read_text(encoding="utf-8")) for path in site.rglob("*.html")}
    errors = []
    for path, page in parsed.items():
        name = path.relative_to(site)
        if len(page.ids) != len(set(page.ids)):
            errors.append(f"{name}: duplicate anchors")
        assert page.canonical and page.canonical.startswith(PORTAL.SITE)
        for raw in page.links:
            link = urlsplit(raw)
            if link.scheme or link.netloc:
                continue
            target = (path.parent / unquote(link.path)).resolve() if link.path else path
            if target.is_dir():
                target /= "index.html"
            if not target.is_relative_to(site) or not target.is_file():
                errors.append(f"{name}: missing {raw}")
            elif link.fragment and target.suffix == ".html" and unquote(link.fragment) not in parsed[target].ids:
                errors.append(f"{name}: missing anchor {raw}")
    assert not errors, "\n".join(errors)


def test_release_and_repository_editions_remain_distinct(site: Path) -> None:
    current = (site / "reference.html").read_text(encoding="utf-8")
    released = (site / PORTAL.RELEASE_PATH / "reference.html").read_text(encoding="utf-8")
    released_commands = set(re.findall(r'id="(cli-[a-z0-9-]+)"', released))
    assert released_commands and released_commands <= set(re.findall(r'id="(cli-[a-z0-9-]+)"', current))
    repository_version = verifier_package.__version__
    assert f"package version {repository_version}" in current
    assert f"package version {PORTAL.RELEASE}" in released
    assert "UNRELEASED SOURCE" not in released
    coordinate = json.loads((site / "portal-coordinate.json").read_text(encoding="utf-8"))
    assert coordinate["release_version"] == "1.5.0"
    assert coordinate["release_commit"] in released
    assert PORTAL.REPOSITORY + "/blob/main/" not in released
    for prefix in ("", PORTAL.RELEASE_PATH):
        page_coordinate = json.loads((site / prefix / "documentation-coordinate.json").read_text(encoding="utf-8"))
        assert page_coordinate["canonical_base_url"] == PORTAL.SITE + prefix


def test_search_results_bind_to_real_sections_and_correct_edition(site: Path) -> None:
    entries = json.loads((site / "search-index.json").read_text(encoding="utf-8"))
    pages = {path.relative_to(site).as_posix(): Page(path.read_text(encoding="utf-8")) for path in site.rglob("*.html")}
    for entry in entries:
        route, _, anchor = entry["url"].partition("#")
        assert route in pages
        if anchor:
            assert anchor in pages[route].ids
        assert entry["edition"] == ("release" if route.startswith(PORTAL.RELEASE_PATH) else "repository")
    assert any(item["title"] == "compute_canonical_digest function" for item in entries)
    assert any("Your first receipt" in item["title"] for item in entries)


def test_task_guides_are_navigable_and_do_not_claim_release_coverage(site: Path) -> None:
    """Bind the onboarding guides to real routes and to the correct edition.

    The pinned 1.5.0 release includes these pages. Its navigation must retain
    the release coordinate rather than silently routing to newer source.
    """

    guides = (
        "docs/USE_CASES.html",
        "docs/PYTHON_API_GUIDE.html",
        "docs/tutorials/SEAL_AN_ARTIFACT.html",
        "docs/tutorials/PUBLISH_A_SILO.html",
    )
    for route in guides:
        assert (site / route).is_file()
        assert (site / PORTAL.RELEASE_PATH / route).is_file()

    groups = dict(PORTAL.navigation("", site))
    assert groups["v2.0.0 source reference"][:2] == [
        ("Commands", "reference.html#cli"),
        ("Python exports", "reference.html#api"),
    ]
    assert ("Python API guide", "docs/PYTHON_API_GUIDE.html") in groups["v2.0.0 source reference"]
    assert ("Typical use cases", "docs/USE_CASES.html") in groups["Start here"]
    assert groups["Published archive · 1.5.0"][0] == ("Release introduction", PORTAL.RELEASE_PATH + "index.html")

    candidate = groups["Version 2.0.0 candidate"]
    assert ("Candidate scope and migration", "docs/V2_CANDIDATE.html") in candidate
    assert ("Open contradictions", "project/TIME.html") in candidate
    assert "Version 2.0.0 candidate" not in dict(PORTAL.navigation(PORTAL.RELEASE_PATH, site))
    current_home = (site / "index.html").read_text(encoding="utf-8")
    release_home = (site / PORTAL.RELEASE_PATH / "index.html").read_text(encoding="utf-8")
    assert "v2.0.0 candidate source" in current_home
    assert 'href="reference.html#api"' in current_home
    assert 'href="releases/1.5.0/reference.html#api"' not in current_home.split('<div class="portal-content">', 1)[1]
    assert 'value="repository" selected' in current_home
    assert 'python -m pip install .' in current_home
    assert "verifier-standard==1.5.0" not in current_home
    assert "Version 2.0.0 candidate" not in release_home
    assert 'value="release" selected' in release_home
    assert 'verifier-standard==1.5.0' in release_home
    assert 'href="../../releases/1.5.0/docs/INSTALLATION.html"' in release_home

    released = dict(PORTAL.navigation(PORTAL.RELEASE_PATH, site))
    for _, target in released["Tutorials"] + released["Start here"][1:]:
        assert target.startswith(PORTAL.RELEASE_PATH)

    entries = json.loads((site / "search-index.json").read_text(encoding="utf-8"))
    titles = {item["title"] for item in entries if item["edition"] == "repository"}
    assert "Seal an artifact and detect a change" in titles
    assert "Publish a verification-artifact silo" in titles


def test_schema_bytes_and_existing_identifier_origin_are_preserved(site: Path) -> None:
    for folder in (ROOT / "receipts/schema", ROOT / "src/verifier/schemas"):
        for source in folder.glob("*.json"):
            assert (site / "schemas" / source.name).read_bytes() == source.read_bytes()
            payload = json.loads(source.read_text(encoding="utf-8"))
            assert payload["$id"].startswith(PORTAL.OLD_SITE + "schemas/")


def test_presentation_preserves_math_lists_and_existing_anchors() -> None:
    original = '<main><aside>Old navigation</aside><article><h1>Guide</h1><h2 id="exact">Exact</h2><ol start="4"><li>Four<ul><li>Nested</li></ul></li></ol><p><code>x &lt; y</code></p><h2>Exact</h2><h2>Exact</h2></article></main>'
    content, title, outline = PORTAL.prepare_content(original)
    assert title == "Guide"
    assert '<ol start="4"><li>Four<ul><li>Nested</li></ul></li></ol>' in content
    assert '<code>x &lt; y</code>' in content
    assert outline == [("exact", "Exact"), ("exact-2", "Exact"), ("exact-3", "Exact")]
    assert "Old navigation" not in content
    legacy, _, _ = PORTAL.prepare_content('<main><h1>Demo</h1><h2 id="3060-second-demonstration">30–60 second demonstration</h2><a href="#30-60-second-demonstration">Demo</a></main>')
    assert set(Page(legacy).ids) == {"3060-second-demonstration", "30-60-second-demonstration"}


def test_portal_rejects_unsafe_output_and_non_origin_base(tmp_path: Path) -> None:
    occupied = tmp_path / "occupied"
    occupied.mkdir()
    sentinel = occupied / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")
    with pytest.raises(ValueError, match="new or empty"):
        PORTAL.build(occupied)
    assert sentinel.read_text(encoding="utf-8") == "keep"
    with pytest.raises(ValueError, match="https origin"):
        PORTAL.build(tmp_path / "unused", base_url="https://example.com/subpath/")
    with pytest.raises(ValueError, match="under build"):
        PORTAL.build(ROOT / "docs" / "accidental-output")


def test_release_tag_must_match_pinned_commit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PORTAL, "run", lambda *args, **kwargs: "0" * 40)
    with pytest.raises(ValueError, match="pinned documentation commit"):
        PORTAL.export_release(tmp_path / "changed-release")
    assert not (tmp_path / "changed-release").exists()

# Deliberately invalid dummy values: these fixtures never use real credentials.
DUMMY_BUILD_SECRETS = {
    "ANTHROPIC_API_KEY": "DUMMY_DOCS_ANTHROPIC_VALUE",
    "OPENAI_API_KEY": "DUMMY_DOCS_OPENAI_VALUE",
    "HF_CLI_TOKEN": "DUMMY_DOCS_HF_VALUE",
    "GITHUB_PERSONAL_ACCESS_TOKEN": "DUMMY_DOCS_GITHUB_VALUE",
    "AWS_SECRET_ACCESS_KEY": "DUMMY_DOCS_AWS_VALUE",
    "OPAQUE_SETTING": "DUMMY_DOCS_UNNAMED_VALUE",
}


def test_portal_environment_selects_build_settings_without_credentials(monkeypatch, tmp_path):
    inherited = dict(DUMMY_BUILD_SECRETS, PATH="selected-local-tools", TEMP="selected-temp",
        PYTHONPATH="unselected-source", HTTPS_PROXY="unselected-proxy")
    monkeypatch.setattr(PORTAL.os, "environ", inherited)
    selected = PORTAL.build_environment(tmp_path)
    assert selected["PATH"] == "selected-local-tools"
    assert selected["TEMP"] == "selected-temp"
    assert selected["PYTHONPATH"] == str(tmp_path / "src")
    assert selected["PYTHONNOUSERSITE"] == selected["PIP_NO_INDEX"] == "1"
    assert not set(DUMMY_BUILD_SECRETS) & set(selected)
    assert "HTTPS_PROXY" not in selected
    assert inherited == dict(DUMMY_BUILD_SECRETS, PATH="selected-local-tools", TEMP="selected-temp",
        PYTHONPATH="unselected-source", HTTPS_PROXY="unselected-proxy")


def test_both_portal_assemblers_receive_only_selected_environment(monkeypatch, tmp_path):
    monkeypatch.setattr(PORTAL.os, "environ", dict(DUMMY_BUILD_SECRETS, PATH="local-tools"))
    calls = []
    def child(arguments, **kwargs):
        calls.append((arguments, kwargs))
    monkeypatch.setattr(PORTAL.subprocess, "run", child)
    PORTAL.assemble(tmp_path, tmp_path / "site", "WORKTREE")
    assert len(calls) == 2
    assert [call[0][3] for call in calls] == ["--check", "--output"]
    assert all(call[1]["cwd"] == tmp_path for call in calls)
    assert all(not set(DUMMY_BUILD_SECRETS) & set(call[1]["env"]) for call in calls)
    assert all(call[1]["env"]["PYTHONPATH"] == str(tmp_path / "src") for call in calls)


def test_local_git_helper_does_not_inherit_credentials(monkeypatch, tmp_path):
    from types import SimpleNamespace
    monkeypatch.setattr(PORTAL.os, "environ", dict(DUMMY_BUILD_SECRETS, PATH="local-tools"))
    calls = []
    def child(arguments, **kwargs):
        calls.append(kwargs)
        return SimpleNamespace(stdout=" local-object-id ")
    monkeypatch.setattr(PORTAL.subprocess, "run", child)
    assert PORTAL.run(["git", "rev-parse", "HEAD"], cwd=tmp_path) == "local-object-id"
    assert not set(DUMMY_BUILD_SECRETS) & set(calls[0]["env"])


def test_failed_assembler_pytest_locals_do_not_disclose_dummy_secrets(tmp_path):
    """Reproduce the original traceback path in a subprocess using dummy secrets."""
    import subprocess
    import sys
    portal_path = ROOT / "scripts/build_docs_portal.py"
    probe = tmp_path / "test_failed_portal_probe.py"
    probe.write_text(
        "import importlib.util, subprocess\n"
        "from pathlib import Path\n"
        f"spec = importlib.util.spec_from_file_location('probe_portal', {str(portal_path)!r})\n"
        "portal = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(portal)\n"
        "def fail_child(arguments, **kwargs):\n"
        "    raise subprocess.CalledProcessError(1, arguments)\n"
        "def test_assembler_failure(monkeypatch, tmp_path):\n"
        "    monkeypatch.setattr(portal.subprocess, 'run', fail_child)\n"
        "    portal.assemble(tmp_path, tmp_path / 'site', 'WORKTREE')\n",
        encoding="utf-8")
    environment = PORTAL.build_environment(ROOT)
    environment.update(DUMMY_BUILD_SECRETS)
    environment["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    result = subprocess.run([sys.executable, "-B", "-m", "pytest", str(probe), "-q",
        "--showlocals", "--tb=long", "-o", "addopts=", "-o", "pythonpath=",
        "-p", "no:cacheprovider"], cwd=tmp_path, env=environment,
        capture_output=True, text=True, encoding="utf-8", timeout=20)
    assert result.returncode == 1
    assert "CalledProcessError" in result.stdout and "kwargs" in result.stdout
    assert all(value not in result.stdout + result.stderr for value in DUMMY_BUILD_SECRETS.values())


def test_build_docs_heading_anchors_do_not_collide_with_numbered_heading(tmp_path):
    """Repeated 'Sample' headings followed by 'Sample 1' must emit unique anchors."""
    from scripts import build_docs

    renderer = build_docs.MarkdownRenderer(tmp_path, "index.html", {}, "WORKTREE", {})
    renderer.render("# Sample\n\n# Sample\n\n# Sample 1\n")
    anchors = [entry[2] for entry in renderer.outline]
    assert len(anchors) == len(set(anchors)), anchors


def test_build_docs_table_cells_keep_trailing_escaped_pipe(tmp_path):
    """A trailing escaped pipe '\\|' must stay literal instead of being stripped as a border."""
    from scripts import build_docs

    assert build_docs.MarkdownRenderer._table_cells(r"left | right \|") == ["left", "right |"]
