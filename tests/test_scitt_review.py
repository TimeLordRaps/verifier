from __future__ import annotations

import hashlib
import json

import pytest


pytest.importorskip("rfc8785")
pytest.importorskip("cryptography")

from verifier.interoperability.scitt.review import (
    ReviewError,
    ReviewResourceLimit,
    canonicalize_json,
    jcs_sha256,
    main,
    run_digest_vectors,
    sha256_digest,
    sign_ed25519,
    verify_ed25519,
)


def _keys() -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    return (
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )


def test_rfc8785_canonicalization_is_exact_utf8_and_sorted() -> None:
    source = '{ "b": 1, "a": "é" }'.encode()
    assert canonicalize_json(source) == '{"a":"é","b":1}'.encode()
    assert jcs_sha256(source) == hashlib.sha256(canonicalize_json(source)).hexdigest()


def test_duplicate_members_nonfinite_numbers_and_malformed_json_are_rejected() -> None:
    with pytest.raises(ReviewError, match="duplicate JSON member"):
        canonicalize_json(b'{"a":1,"a":2}')
    with pytest.raises(ReviewError, match="not permitted"):
        canonicalize_json(b'{"a":NaN}')
    with pytest.raises(ReviewError, match="malformed"):
        canonicalize_json(b'{"a":')


def test_canonicalization_and_digest_resource_limits_are_explicit() -> None:
    with pytest.raises(ReviewResourceLimit, match="max_input_bytes"):
        canonicalize_json(b'{"a":1}', max_input_bytes=2)
    with pytest.raises(ReviewResourceLimit, match="max_input_bytes"):
        sha256_digest(b"123", max_input_bytes=2)


def test_ed25519_sign_and_verify_exact_bytes() -> None:
    private, public = _keys()
    message = b'exact review result bytes\n'
    signature = sign_ed25519(message, private)
    assert len(signature) == 64
    assert verify_ed25519(message, signature, public) is True
    assert verify_ed25519(message + b"mutation", signature, public) is False


def test_ed25519_rejects_wrong_key_type_and_malformed_pem() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key

    ec_private = generate_private_key(SECP256R1())
    ec_pem = ec_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(ReviewError, match="must be Ed25519"):
        sign_ed25519(b"message", ec_pem)
    with pytest.raises(ReviewError, match="malformed"):
        verify_ed25519(b"message", b"signature", b"not pem")


def test_vector_report_runs_positive_and_digest_mismatch_vectors() -> None:
    subject = b'{"a":1,"b":2}'
    expected = jcs_sha256(subject)
    report = run_digest_vectors(
        subject,
        expected_sha256="sha256:" + expected,
        mutations={
            "changed-a": b'{"a":2,"b":2}',
            "added-c": b'{"a":1,"b":2,"c":3}',
        },
    )
    assert report.conclusion == "PASS"
    assert [item.name for item in report.vectors] == [
        "positive.subject-jcs-sha256",
        "negative.added-c",
        "negative.changed-a",
    ]
    assert all(item.passed for item in report.vectors)


def test_vector_report_exposes_canonically_equivalent_negative_vector() -> None:
    subject = b'{"a":1,"b":2}'
    report = run_digest_vectors(
        subject,
        expected_sha256=jcs_sha256(subject),
        mutations={"whitespace-only": b'{ "b": 2, "a": 1 }'},
    )
    assert report.conclusion == "FAIL"
    assert report.vectors[-1].passed is False
    assert report.vectors[-1].reason == "mutation was canonically equivalent"


def test_vector_report_rejects_bad_expected_digest_and_vector_limit() -> None:
    with pytest.raises(ReviewError, match="lowercase SHA-256"):
        run_digest_vectors(b"{}", expected_sha256="ABC", mutations={})
    with pytest.raises(ReviewResourceLimit, match="max_vectors"):
        run_digest_vectors(
            b"{}",
            expected_sha256=jcs_sha256(b"{}"),
            mutations={"one": b'{"a":1}'},
            max_vectors=0,
        )


def test_cli_canonicalize_digest_and_vectors(tmp_path, capsys) -> None:
    subject = tmp_path / "subject.json"
    mutation = tmp_path / "mutation.json"
    canonical = tmp_path / "canonical.json"
    report_path = tmp_path / "report.json"
    subject.write_bytes(b'{ "b":2, "a":1 }')
    mutation.write_bytes(b'{"a":2,"b":2}')

    assert main(["canonicalize", str(subject), "--output", str(canonical)]) == 0
    assert canonical.read_bytes() == b'{"a":1,"b":2}'
    assert main(["digest", str(subject)]) == 0
    assert capsys.readouterr().out.strip() == jcs_sha256(subject.read_bytes())
    assert (
        main(
            [
                "vectors",
                str(subject),
                "--expected-sha256",
                jcs_sha256(subject.read_bytes()),
                "--mutation",
                f"changed={mutation}",
                "--output",
                str(report_path),
            ]
        )
        == 0
    )
    report = json.loads(report_path.read_text())
    assert report["conclusion"] == "PASS"
    assert report["vectors"][1]["name"] == "negative.changed"


def test_cli_sign_and_verify_raw_and_jcs_modes(tmp_path, capsys) -> None:
    private, public = _keys()
    message = tmp_path / "message.json"
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    signature_path = tmp_path / "signature.bin"
    message.write_bytes(b'{ "b":2, "a":1 }')
    private_path.write_bytes(private)
    public_path.write_bytes(public)

    assert (
        main(
            [
                "sign",
                str(message),
                "--private-key",
                str(private_path),
                "--signature-out",
                str(signature_path),
                "--mode",
                "jcs",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "verify",
                str(message),
                "--public-key",
                str(public_path),
                "--signature",
                str(signature_path),
                "--mode",
                "jcs",
            ]
        )
        == 0
    )
    assert capsys.readouterr().out.strip() == "PASS"
    message.write_bytes(b'{"a":9,"b":2}')
    assert (
        main(
            [
                "verify",
                str(message),
                "--public-key",
                str(public_path),
                "--signature",
                str(signature_path),
                "--mode",
                "jcs",
            ]
        )
        == 1
    )
    assert capsys.readouterr().out.strip() == "FAIL"
