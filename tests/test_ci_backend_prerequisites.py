# Terminology: continuous integration (CI).
"""Continuous integration (CI) signing-backend prerequisite checks."""
from __future__ import annotations

import ast
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
JOBS = {
    "base": ".[test,seal]",
    "coverage": ".[test,seal]",
    "platform-python-contracts": ".[test,seal,scitt]",
    "artifact-seal": ".[test,seal]",
    "scitt-crypto": ".[test,scitt]",
}


def backend_command(job: str) -> str:
    workflow = yaml.safe_load(WORKFLOW.read_bytes())
    steps = workflow["jobs"][job]["steps"]
    lines = [line.strip() for step in steps for line in step.get("run", "").splitlines()]
    install = next(i for i, line in enumerate(lines) if "pip install" in line and JOBS[job] in line)
    prereqs = [(i, line) for i, line in enumerate(lines) if "cryptography-version-differs=" in line]
    assert len(prereqs) == 1
    index, line = prereqs[0]
    run_tests = next(i for i, line in enumerate(lines) if " -m pytest" in line or " -m coverage run" in line)
    assert install < index < run_tests
    assert line.startswith('python -c "') and line.endswith('"')
    code = line[len('python -c "'):-1]
    parsed = ast.parse(code)
    # Match the workflow discovery boundary: dynamic Python dispatch is unresolved.
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"__import__", "compile", "eval", "exec"}
        for node in ast.walk(parsed)
    )
    imports = {node.module for node in ast.walk(parsed) if isinstance(node, ast.ImportFrom)}
    assert {"cryptography.hazmat.primitives", "cryptography.hazmat.primitives.asymmetric.ed25519"} <= imports
    return code


@pytest.mark.parametrize("job", JOBS)
@pytest.mark.parametrize("scenario", ["valid", "wrong-version", "missing-ed25519"])
def test_hosted_backend_prerequisite_is_fail_closed_under_optimization(tmp_path, job, scenario):
    code = backend_command(job)
    root = tmp_path / "fake"
    package = root / "cryptography"
    asym = package / "hazmat/primitives/asymmetric"
    asym.mkdir(parents=True)
    for path in (package / "hazmat/__init__.py", package / "hazmat/primitives/__init__.py",
                 asym / "__init__.py", package / "hazmat/primitives/serialization.py",
                 root / "cbor2.py", root / "scitt_cose.py"):
        path.write_text("", encoding="utf-8")
    version = "49.0.0" if scenario == "wrong-version" else "50.0.0"
    (package / "__init__.py").write_text("__version__ = " + repr(version) + "\n", encoding="utf-8")
    if scenario != "missing-ed25519":
        (asym / "ed25519.py").write_text("class Ed25519PrivateKey: pass\n", encoding="utf-8")
    environment = dict(os.environ, PYTHONPATH=str(root), PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run([sys.executable, "-B", "-O", "-c", code], cwd=tmp_path,
                            env=environment, capture_output=True, text=True, timeout=30)
    assert (result.returncode == 0) == (scenario == "valid"), (job, scenario, result.stderr)
