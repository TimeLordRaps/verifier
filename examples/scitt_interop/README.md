# VSTD/SCITT cryptographic interoperability example

> **Experimental and non-normative.** This example creates real COSE signatures and
> an RFC9162 SHA-256 inclusion receipt in a local one-entry test log.
> It does not operate a production SCITT Transparency Service, publish to a public
> log, or demonstrate third-party monitoring.

## What it proves

The example executes this chain:

```text
artifact bytes
  -> grounded VSTD-4 digest predicate
  -> independently checked VSTD PASS certificate
  -> deterministic experimental VSTD/SCITT payload
  -> RFC 9943-style EdDSA COSE Signed Statement
  -> RFC 9942 / RFC9162_SHA256 signed inclusion receipt
  -> independent statement and receipt verification
  -> composed result preserving both native verdicts
```

It proves, under the emitted public keys and local test-log policy, that the exact
Signed Statement is authentic and included in the one-entry VDS, and that the exact
embedded VSTD certificate independently checks as PASS for the artifact digest
predicate. It does not prove artifact safety, production-service registration,
public witnessing, issuer authority outside the test, or arbitrary payload truth.

## Identity and privacy boundary

The VSTD receipt is produced and checkable before SCITT is applied. This example
then deliberately adds a fixed issuer, signature, subject, registration time, and
transparency-service coordinate because those are part of the selected SCITT
profile. It is therefore **not** a zero-identity or zero-knowledge example: the
payload is disclosed, and the issuer and statement can be correlated. SCITT is an
optional accountability wrapper here, not a prerequisite for VSTD verification.

Before issuing the local receipt, the example policy verifies the statement
signature and requires the exact test issuer, VSTD subject, payload content type,
and experimental profile identifier. The policy identifier is retained in the
normalized SCITT observation.

## Setup

From the repository root:

```bash
python -m pip install -e ".[scitt]"
```

The optional extra is pinned in `pyproject.toml`:

- `scitt-cose==0.2.2`
- `cbor2==6.1.4`
- `cryptography==50.0.0`
- `rfc8785==0.1.4`

`scitt-cose` is an independent implementation, not an IETF publication or
endorsement. The normative wire references are [RFC 9943](https://datatracker.ietf.org/doc/html/rfc9943), [RFC 9942](https://datatracker.ietf.org/doc/html/rfc9942), RFC 9052/9053, and RFC 9162.

## Produce and verify

```bash
python examples/scitt_interop/demo.py produce
python examples/scitt_interop/demo.py verify
python examples/scitt_interop/demo.py boundary
```

The producer writes a deterministic canonical VSTD payload plus real COSE artifacts
under `generated/`. Fresh ephemeral signing keys are generated on each production
run, so the public keys, signatures, and their hashes intentionally change. The
checked-in specimen remains deterministically verifiable, but producing a new
specimen is not byte-reproducible without externally managed fixed keys. The verifier reads
only those artifacts, the two public keys, the local artifact, and the documented
trust coordinates. No private key is written or committed. The ephemeral keys have
no authority outside this example.

## Generated artifacts

| File | Meaning |
|---|---|
| `vstd_receipt.json` | Native VSTD-4 receipt and grounded decision certificate. |
| `vstd_scitt_payload.json` | Canonical application payload bytes carried by SCITT. |
| `registration_template.json` | Human-readable normalized input; explicitly **not** COSE. |
| `signed_statement.cose` | Real COSE_Sign1 Signed Statement. |
| `receipt.cose` | Real signed RFC9162_SHA256 inclusion receipt. |
| `transparent_statement.cose` | Signed Statement with receipt attached at COSE header label 394. |
| `issuer_public.pem` | Public key for independent statement verification. |
| `log_public.pem` | Public key for independent receipt verification. |
| `verification_result.json` | Native VSTD result, native SCITT observation, composition, and hashes. |
| `boundary_demo_result.json` | Deterministic evidence that the same authentic statement/receipt cannot establish a claim about mutated artifact bytes. |

## Authentic receipt, unsupported proposition demonstration

```bash
python examples/scitt_interop/demo.py boundary \
  --output examples/scitt_interop/generated
```

The command verifies the checked-in Signed Statement and inclusion Receipt twice.
The second attempt changes only the separately observed artifact bytes; all SCITT
evidence bytes and native SCITT results remain identical. The exact outcomes are:

| Check | Original artifact | Mutated external artifact |
|---|---:|---:|
| Signed Statement signature | PASS | PASS (same original statement) |
| Inclusion Receipt | PASS | PASS (same original statement) |
| VSTD exact artifact composition | PASS | **FAIL — artifact binding mismatch** |

Runtime on the recorded 2026-08-24 Windows/Python 3.12 environment was 0.179 seconds.
The receipt remains authentic for what it actually binds; it cannot be transplanted
to a different artifact while retaining the computational conclusion.

## Adversarial coverage

The SCITT-focused tests cover:

- deterministic serialization and round trips;
- identity, claim-coordinate, artifact, and payload binding;
- valid SCITT registration with VSTD FAIL or UNKNOWN;
- missing, stale, revoked, superseded, conflicted, and unsupported evidence;
- wrong issuer/subject and unaccepted policy coordinates;
- malformed payloads and version mismatches;
- corrupted COSE statement and receipt bytes;
- the invariant that SCITT-only evidence returns
  `computational_verdict = NOT_EVALUATED`.
- the invariant that a composed PASS requires a native VSTD checker result bound to
  the exact embedded receipt;
- the invariant that the native VSTD payload contains no SCITT issuer, transparency
  service, registration policy, or registration time.
- all public `draft-le-scitt-derived-subjects-00` A.1–A.7 JSON vectors and
  supplied deterministic-CBOR vectors;
- distinct composite `pass`, `warning`, `unknown`, `missing`, `stale`, and
  `conflict` conditions without conversion to a VSTD verdict;
- `coverage-reconciliation/2` outcome accounting, `/1` rejection, pinned exclusion,
  and indeterminate preservation;
- RFC 8785 canonicalization, SHA-256 mutation vectors, and exact-byte Ed25519
  signing/verification through established optional dependencies.

Run:

```bash
python -m pytest -q \
  tests/test_scitt_interop.py \
  tests/test_scitt_crypto_example.py \
  tests/test_scitt_derived_subjects.py \
  tests/test_scitt_evidence_profiles.py \
  tests/test_scitt_review.py
```
