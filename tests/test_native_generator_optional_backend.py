"""Optional native-generator backend boundaries through real isolated imports."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from test_build_self_polish_native_cases import _builder
from test_self_polish_native_replay import (
    _sim_patch_builder,
    test_installed_case_payload_rejects_duplicate_json_keys as _assert_duplicate_keys_refused,
)


ROOT = Path(__file__).resolve().parents[1]
_HELPERS = {
    ("test_build_self_polish_native_cases.py", "_builder"): _builder,
    ("test_self_polish_native_replay.py", "_sim_patch_builder"): _sim_patch_builder,
}

_IMPORT_PROBE = """\
import json
from pathlib import Path
import runpy
import sys

root, fixture = (Path(value).resolve() for value in sys.argv[1:3])
mode, target = sys.argv[3:5]
sys.path[:0] = [str(fixture), str(fixture / "scripts"), str(root / "src"),
               str(root / "tests"), str(root)]
if mode == "helper":
    if target == "_builder":
        from test_build_self_polish_native_cases import _builder as probe
        assert Path(probe.__code__.co_filename).resolve() == root / "tests/test_build_self_polish_native_cases.py"
    elif target == "_sim_patch_builder":
        from test_self_polish_native_replay import _sim_patch_builder as probe
        assert Path(probe.__code__.co_filename).resolve() == root / "tests/test_self_polish_native_replay.py"
    else:
        raise ValueError(target)
elif mode == "generator":
    def probe():
        runpy.run_path(str(root / "scripts/build_self_polish_native_cases.py"), run_name=target)
else:
    raise ValueError(mode)
try:
    probe()
except ImportError as exc:
    origins = []
    frame = exc.__traceback__
    while frame is not None:
        origins.append(frame.tb_frame.f_code.co_filename)
        frame = frame.tb_next
    print(json.dumps({"name": exc.name, "type": type(exc).__name__, "source": origins[-1]}))
else:
    raise AssertionError("The selected import did not raise")
"""


def _probe_import(tmp_path: Path, mode: str, target: str) -> dict:
    run = subprocess.run(
        [sys.executable, "-I", "-B", "-c", _IMPORT_PROBE, str(ROOT), str(tmp_path), mode, target],
        cwd=tmp_path,
        capture_output=True,
        check=True,
        text=True,
        timeout=35,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return json.loads(run.stdout)


@pytest.mark.parametrize(("filename", "helper"), _HELPERS)
def test_missing_backend_skips_only_generator_helper(monkeypatch, filename, helper):
    monkeypatch.setitem(sys.modules, "cryptography", None)
    with pytest.raises(pytest.skip.Exception, match="OPTIONAL_DEPENDENCY_ABSENT"):
        _HELPERS[filename, helper]()
    # A real native registry parser refusal still runs with the backend absent.
    if helper == "_sim_patch_builder":
        _assert_duplicate_keys_refused(monkeypatch)


@pytest.mark.parametrize(("filename", "helper"), _HELPERS)
def test_other_import_failure_is_not_skipped(tmp_path, filename, helper):
    pytest.importorskip("cryptography", reason="OPTIONAL_DEPENDENCY_ABSENT: exercising generator failure needs the seal backend")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "__init__.py").write_text("", encoding="utf-8")
    name = "build_self_polish_native_cases" if helper == "_builder" else "build_self_polish_sim_case_patch"
    selected = scripts / f"{name}.py"
    selected.write_text("raise ModuleNotFoundError('other dependency absent', name='other_dependency_sentinel')\n",
                        encoding="utf-8")
    assert _probe_import(tmp_path, "helper", helper) == {
        "name": "other_dependency_sentinel", "type": "ModuleNotFoundError", "source": str(selected),
    }


@pytest.mark.parametrize(("filename", "helper"), _HELPERS)
@pytest.mark.parametrize("problem", ["missing-transitive", "import-error", "broken-self"])
def test_broken_backend_transitive_import_is_not_skipped(tmp_path, filename, helper, problem):
    reason, error_type = {
        "missing-transitive": ("backend_dependency_sentinel", "ModuleNotFoundError"),
        "import-error": ("backend_import_sentinel", "ImportError"),
        "broken-self": ("cryptography", "ModuleNotFoundError"),
    }[problem]
    backend = tmp_path / "cryptography.py"
    backend.write_text(f"raise {error_type}('broken backend', name={reason!r})\n", encoding="utf-8")
    assert _probe_import(tmp_path, "helper", helper) == {
        "name": reason, "type": error_type, "source": str(backend),
    }


@pytest.mark.parametrize("run_name", ["scripts._probe_native_builder", "__main__"])
@pytest.mark.parametrize("missing", ["cryptography", "other_dependency_sentinel"])
def test_generator_does_not_mask_import_failures(tmp_path, run_name, missing):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "__init__.py").write_text("", encoding="utf-8")
    renderer = "render_self_polish_native_case_module.py"
    (scripts / renderer).write_bytes((ROOT / "scripts" / renderer).read_bytes())
    patch = scripts / "build_self_polish_sim_case_patch.py"
    patch.write_text(f"raise ModuleNotFoundError('selected dependency absent', name={missing!r})\n",
                     encoding="utf-8")
    assert _probe_import(tmp_path, "generator", run_name) == {
        "name": missing, "type": "ModuleNotFoundError", "source": str(patch),
    }
