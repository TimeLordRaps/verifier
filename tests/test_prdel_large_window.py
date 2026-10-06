"""Exact bounded large-file source regions; no semantic or binary waiver."""
import pytest
from verifier.runtime import prdel


@pytest.mark.parametrize("ending", ["\n", "\r\n"])
@pytest.mark.parametrize("change", ["replace", "insert", "delete"])
def test_large_equal_edges_preserve_exact_small_change(ending, change, monkeypatch):
    lines = [("café-" + str(index) + ending) for index in range(2000)]
    after = list(lines)
    if change == "replace": after[1200] = "changed" + ending
    elif change == "insert": after.insert(1200, "inserted" + ending)
    else: after.pop(1200)
    matcher = prdel.difflib.SequenceMatcher
    products = []
    def bounded(*args, **kwargs):
        products.append(len(args[1]) * len(args[2]))
        assert products[-1] <= 2_000_000
        return matcher(*args, **kwargs)
    monkeypatch.setattr(prdel.difflib, "SequenceMatcher", bounded)
    before_raw, after_raw = "".join(lines).encode(), "".join(after).encode()
    row, = prdel._changes({"source.txt": before_raw}, {"source.txt": after_raw})
    assert products and row["analysis_boundary"] is None
    a,b = row["old_range"]; c,d = row["new_range"]
    assert row["before_text"] == "".join(lines[a-1:b])
    assert row["after_text"] == "".join(after[c-1:d])
    assert lines[:a-1] == after[:c-1] and lines[b:] == after[d:]
    assert lines[:a-1] + after[c-1:d] + lines[b:] == after
    assert row["before_sha256"] == prdel.digest(before_raw)
    assert row["after_sha256"] == prdel.digest(after_raw)


def test_large_changed_window_still_requires_subdivision(monkeypatch):
    monkeypatch.setattr(prdel.difflib, "SequenceMatcher", lambda *args, **kwargs: pytest.fail("unbounded diff"))
    row, = prdel._changes({"large.txt": b"before\n" * 2000}, {"large.txt": b"after\n" * 2000})
    assert row["analysis_boundary"] == "LARGE_REGION_REQUIRES_SUBDIVISION"


def test_binary_change_is_not_supported_by_equal_edge_trimming():
    row, = prdel._changes({"binary": b"\x00before"}, {"binary": b"\x00after"})
    assert row["analysis_boundary"] == "BINARY_CHANGE"


def test_large_mode_only_change_retains_explicit_mode_obligation():
    class Snapshot(dict): pass
    raw = b"same\n" * 2000
    before, after = Snapshot({"script":raw}), Snapshot({"script":raw})
    before.modes = {"script":"100644"}; after.modes = {"script":"100755"}
    row, = prdel._changes(before,after)
    assert row["before_mode"] == "100644" and row["after_mode"] == "100755"
    assert row["before_text"] == row["after_text"] == ""
    assert row["analysis_boundary"] is None
