"""Portable provenance must not disclose producer paths or Git credentials."""

from __future__ import annotations

import json

from verifiable.core.provenance import capture_provenance, portable_remote_origin


def test_capture_uses_a_portable_repository_root_marker(tmp_path):
    record = capture_provenance(
        repo_dir=tmp_path,
        target_name="test",
        portable_id="example.invalid/project",
    )

    payload = record.to_dict()
    assert payload["local_repository_path"] == "."
    assert str(tmp_path.resolve()) not in json.dumps(payload)


def test_network_remote_drops_credentials_query_and_fragment():
    userinfo = "user:secret"
    remote = f"https://{userinfo}@example.invalid/org/project.git?token=secret#private"
    assert portable_remote_origin(remote) == "https://example.invalid/org/project.git"


def test_scp_remote_drops_the_ssh_user():
    scp_remote = "@".join(("private-user", "example.invalid:org/project.git"))
    assert (
        portable_remote_origin(scp_remote)
        == "ssh://example.invalid/org/project.git"
    )


def test_local_remotes_are_not_serialized():
    drive_local = ":/".join(("X", "private/project"))
    assert portable_remote_origin(drive_local) == "LOCAL_REMOTE_REDACTED"
    assert portable_remote_origin("/private/project") == "LOCAL_REMOTE_REDACTED"
    assert portable_remote_origin("file:///private/project") == "LOCAL_REMOTE_REDACTED"
