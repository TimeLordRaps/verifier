"""Reusable, non-normative utilities for independent SCITT payload review.

This module supplies narrow building blocks requested in the public SCITT
reviewer call: RFC 8785 canonicalization, SHA-256 digests, Ed25519 operations,
and positive/mutation vector reporting.  It deliberately does not invent the
assignment-specific review-result envelope or signature preimage; those remain
pending the exact material supplied by the organizer.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence


DEFAULT_MAX_INPUT_BYTES = 16 * 1024 * 1024
VECTOR_REPORT_VERSION = "vstd-scitt-review-vectors/0.1"


class ReviewError(ValueError):
    """Raised for malformed inputs or failed review operations."""


class ReviewDependencyError(ReviewError):
    """Raised when the pinned optional SCITT dependencies are unavailable."""


class ReviewResourceLimit(ReviewError):
    """Raised when explicit local input limits are exhausted."""


def _check_bytes(value: bytes, max_input_bytes: int, label: str) -> None:
    if not isinstance(value, bytes):
        raise ReviewError(f"{label} must be bytes")
    if type(max_input_bytes) is not int or max_input_bytes < 0:
        raise ReviewError("max_input_bytes must be a non-negative integer")
    if len(value) > max_input_bytes:
        raise ReviewResourceLimit(f"{label} exceeds max_input_bytes")


def _reject_constant(value: str) -> None:
    raise ReviewError(f"JSON constant {value!r} is not permitted by I-JSON/JCS")


def _unique_object(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReviewError(f"duplicate JSON member {key!r}")
        result[key] = value
    return result


def _parse_json(data: bytes, max_input_bytes: int) -> Any:
    _check_bytes(data, max_input_bytes, "JSON input")
    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except ReviewError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReviewError("JSON input is malformed") from exc


def canonicalize_json(
    data: bytes, *, max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES
) -> bytes:
    """Canonicalize JSON using the pinned RFC 8785 implementation."""

    value = _parse_json(data, max_input_bytes)
    try:
        import rfc8785
    except ImportError as exc:
        raise ReviewDependencyError(
            "RFC 8785 support requires the pinned 'scitt' optional dependency"
        ) from exc
    try:
        return rfc8785.dumps(value)
    except (ValueError, TypeError) as exc:
        raise ReviewError(f"JSON value is outside the RFC 8785 domain: {exc}") from exc


def sha256_digest(data: bytes, *, max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES) -> str:
    _check_bytes(data, max_input_bytes, "digest input")
    return hashlib.sha256(data).hexdigest()


def jcs_sha256(data: bytes, *, max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES) -> str:
    return sha256_digest(
        canonicalize_json(data, max_input_bytes=max_input_bytes),
        max_input_bytes=max_input_bytes,
    )


def _serialization():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:
        raise ReviewDependencyError(
            "Ed25519 support requires the pinned 'scitt' optional dependency"
        ) from exc
    return serialization, Ed25519PrivateKey, Ed25519PublicKey


def sign_ed25519(message: bytes, private_key_pem: bytes) -> bytes:
    """Sign exact caller-selected bytes with an existing Ed25519 PEM key."""

    _check_bytes(message, DEFAULT_MAX_INPUT_BYTES, "message")
    _check_bytes(private_key_pem, DEFAULT_MAX_INPUT_BYTES, "private key")
    serialization, private_type, _ = _serialization()
    try:
        key = serialization.load_pem_private_key(private_key_pem, password=None)
    except (TypeError, ValueError) as exc:
        raise ReviewError("private key PEM is malformed or encrypted") from exc
    if not isinstance(key, private_type):
        raise ReviewError("private key must be Ed25519")
    return key.sign(message)


def verify_ed25519(message: bytes, signature: bytes, public_key_pem: bytes) -> bool:
    """Verify exact bytes; return ``False`` for signature mismatch."""

    _check_bytes(message, DEFAULT_MAX_INPUT_BYTES, "message")
    _check_bytes(signature, DEFAULT_MAX_INPUT_BYTES, "signature")
    _check_bytes(public_key_pem, DEFAULT_MAX_INPUT_BYTES, "public key")
    serialization, _, public_type = _serialization()
    try:
        from cryptography.exceptions import InvalidSignature

        key = serialization.load_pem_public_key(public_key_pem)
    except (TypeError, ValueError) as exc:
        raise ReviewError("public key PEM is malformed") from exc
    if not isinstance(key, public_type):
        raise ReviewError("public key must be Ed25519")
    try:
        key.verify(signature, message)
    except InvalidSignature:
        return False
    return True


def _normalize_sha256(value: str, label: str) -> str:
    if not isinstance(value, str):
        raise ReviewError(f"{label} must be a lowercase SHA-256 digest")
    digest = value.removeprefix("sha256:")
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise ReviewError(f"{label} must be a lowercase SHA-256 digest")
    return digest


@dataclass(frozen=True)
class ReviewVectorResult:
    name: str
    expected: str
    actual_sha256: str
    passed: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "expected": self.expected,
            "actual_sha256": self.actual_sha256,
            "passed": self.passed,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ReviewVectorReport:
    subject_sha256: str
    canonicalization: str
    conclusion: str
    vectors: tuple[ReviewVectorResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": VECTOR_REPORT_VERSION,
            "subject_sha256": self.subject_sha256,
            "canonicalization": self.canonicalization,
            "conclusion": self.conclusion,
            "vectors": [item.to_dict() for item in self.vectors],
        }


def run_digest_vectors(
    subject_json: bytes,
    *,
    expected_sha256: str,
    mutations: Mapping[str, bytes],
    max_vectors: int = 1_024,
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES,
) -> ReviewVectorReport:
    """Run one positive JCS digest vector and named digest-mismatch mutations."""

    if type(max_vectors) is not int or max_vectors < 0:
        raise ReviewError("max_vectors must be a non-negative integer")
    if len(mutations) > max_vectors:
        raise ReviewResourceLimit("mutation count exceeds max_vectors")
    expected = _normalize_sha256(expected_sha256, "expected_sha256")
    canonical_subject = canonicalize_json(subject_json, max_input_bytes=max_input_bytes)
    subject_digest = sha256_digest(canonical_subject, max_input_bytes=max_input_bytes)
    vectors = [
        ReviewVectorResult(
            name="positive.subject-jcs-sha256",
            expected=expected,
            actual_sha256=subject_digest,
            passed=subject_digest == expected,
            reason="canonical subject digest matches" if subject_digest == expected else "canonical subject digest mismatch",
        )
    ]
    seen_names: set[str] = set()
    for name, mutation in sorted(mutations.items()):
        if not isinstance(name, str) or not name:
            raise ReviewError("mutation names must be non-empty strings")
        if name in seen_names:
            raise ReviewError("mutation names must be unique")
        seen_names.add(name)
        mutation_digest = jcs_sha256(mutation, max_input_bytes=max_input_bytes)
        changed = mutation_digest != subject_digest
        vectors.append(
            ReviewVectorResult(
                name=f"negative.{name}",
                expected="digest-mismatch",
                actual_sha256=mutation_digest,
                passed=changed,
                reason="mutation changed the canonical digest" if changed else "mutation was canonically equivalent",
            )
        )
    conclusion = "PASS" if all(item.passed for item in vectors) else "FAIL"
    return ReviewVectorReport(
        subject_sha256=subject_digest,
        canonicalization="RFC8785",
        conclusion=conclusion,
        vectors=tuple(vectors),
    )


def _message_bytes(path: Path, mode: str) -> bytes:
    data = path.read_bytes()
    if mode == "jcs":
        return canonicalize_json(data)
    if mode == "raw":
        return data
    raise ReviewError("mode must be 'jcs' or 'raw'")


def _parse_mutation(value: str) -> tuple[str, Path]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("mutation must use NAME=PATH")
    name, path = value.split("=", 1)
    if not name or not path:
        raise argparse.ArgumentTypeError("mutation must use non-empty NAME=PATH")
    return name, Path(path)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Experimental exact-byte/JCS utilities for independent SCITT review"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    canonicalize = subparsers.add_parser("canonicalize")
    canonicalize.add_argument("input", type=Path)
    canonicalize.add_argument("--output", type=Path)

    digest = subparsers.add_parser("digest")
    digest.add_argument("input", type=Path)
    digest.add_argument("--mode", choices=("jcs", "raw"), default="jcs")

    sign = subparsers.add_parser("sign")
    sign.add_argument("input", type=Path)
    sign.add_argument("--private-key", type=Path, required=True)
    sign.add_argument("--signature-out", type=Path, required=True)
    sign.add_argument("--mode", choices=("jcs", "raw"), default="jcs")

    verify = subparsers.add_parser("verify")
    verify.add_argument("input", type=Path)
    verify.add_argument("--public-key", type=Path, required=True)
    verify.add_argument("--signature", type=Path, required=True)
    verify.add_argument("--mode", choices=("jcs", "raw"), default="jcs")

    vectors = subparsers.add_parser("vectors")
    vectors.add_argument("subject", type=Path)
    vectors.add_argument("--expected-sha256", required=True)
    vectors.add_argument("--mutation", action="append", default=[], type=_parse_mutation)
    vectors.add_argument("--output", type=Path)

    args = parser.parse_args(argv)
    if args.command == "canonicalize":
        result = canonicalize_json(args.input.read_bytes())
        if args.output:
            args.output.write_bytes(result)
        else:
            print(result.decode("utf-8"))
        return 0
    if args.command == "digest":
        print(sha256_digest(_message_bytes(args.input, args.mode)))
        return 0
    if args.command == "sign":
        signature = sign_ed25519(
            _message_bytes(args.input, args.mode), args.private_key.read_bytes()
        )
        args.signature_out.write_bytes(signature)
        print(base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"))
        return 0
    if args.command == "verify":
        ok = verify_ed25519(
            _message_bytes(args.input, args.mode),
            args.signature.read_bytes(),
            args.public_key.read_bytes(),
        )
        print("PASS" if ok else "FAIL")
        return 0 if ok else 1
    if args.command == "vectors":
        mutation_paths = dict(args.mutation)
        if len(mutation_paths) != len(args.mutation):
            raise ReviewError("mutation names must be unique")
        report = run_digest_vectors(
            args.subject.read_bytes(),
            expected_sha256=args.expected_sha256,
            mutations={name: path.read_bytes() for name, path in mutation_paths.items()},
        )
        encoded = json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(encoded, encoding="utf-8")
        else:
            print(encoded, end="")
        return 0 if report.conclusion == "PASS" else 1
    raise ReviewError("unreachable command")


if __name__ == "__main__":
    raise SystemExit(main())

