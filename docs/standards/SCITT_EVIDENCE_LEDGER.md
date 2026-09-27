# SCITT interoperability evidence ledger

> **Status:** experimental, non-normative local implementation evidence captured
> 2026-08-24. No external submission, publication, reviewer allocation, WG review,
> production Transparency Service, or independent implementation is claimed.

## Environment and repository coordinates

| Coordinate | Recorded value |
|---|---|
| Repository | `TimeLordRaps/verifier` isolated local worktree |
| Branch | `codex/scitt-interop` |
| Starting commit for this follow-up | `14148d453d7285f1b72beb6e71d390b4b62c3665` |
| Python | 3.12.8, conda-forge build, 64-bit |
| OS | Windows 11 `10.0.26200` |
| `pytest` | 9.1.1 |
| `scitt-cose` | 0.2.2 |
| `cbor2` | 6.1.4 |
| `cryptography` | 50.0.0 |
| `rfc8785` | 0.1.4 |
| Base runtime dependencies | Zero; all four packages above remain in optional `scitt` extra |

## Validation record

Commands are run from the repository root with the checked-in `.venv` interpreter.

| Scope | Command | Exact result | Wall time |
|---|---|---:|---:|
| Pre-change focused SCITT baseline | `python -m pytest -q tests/test_scitt_interop.py tests/test_scitt_crypto_example.py` | 36 passed | 0.783 s |
| Pre-change full baseline | `python -m pytest -q` | 279 passed, 4 skipped | 72.432 s |
| Final SCITT-focused suite after current-reference correction | `python -m pytest -q tests/test_scitt_interop.py tests/test_scitt_crypto_example.py tests/test_scitt_derived_subjects.py tests/test_scitt_evidence_profiles.py tests/test_scitt_review.py` | **91 passed** (pytest: 0.28 s) | 0.523 s |
| Final full suite after current-reference correction | `python -m pytest -q` | **334 passed, 4 skipped** (pytest: 46.45 s) | 46.703 s |
| Presentation/privacy/claim gate | `python scripts/check_presentation.py` | `[PRESENTATION OK] links, versions, boundaries, paths, and visual assets` | 1.065 s |
| Bytecode compilation | `python -m compileall -q src examples/scitt_interop tests` | PASS, no output | 0.115 s |
| Environment consistency | `python -m pip check` | `No broken requirements found.` | 0.330 s |
| Optional-dependency isolation | `python -S` importing adapter, Derived Subjects, evidence profiles, and review module | `stdlib imports OK` | included in 2.706 s combined check |
| Package build | `python -m build --outdir <TEMP>` with the installed pinned `build==1.5.0` release extra | `verifier_standard-1.1.3.tar.gz` and `verifier_standard-1.1.3-py3-none-any.whl` built successfully outside the repository | 7.125 s |
| Normative diff | `git diff --name-only -- standard standards specification specifications receipts src/verifier/core src/verifier/specifications` | empty | <1 s |
| Boundary demonstration | `python examples/scitt_interop/demo.py boundary --output examples/scitt_interop/generated` | expected original PASS / mutated FAIL result captured | 0.179 s |

The repository has no configured formatter, linter, or static type checker. Per
`AGENTS.md`, none was added or invented for this sprint. This is recorded as not
configured, not silently reported as a pass.

## Demonstrated claims

| Claim | Exact evidence | Result |
|---|---|---|
| VSTD can be represented in SCITT without discarding its native receipt/coordinate/bounds | `adapter.py`; round-trip and strict-key tests | Demonstrated locally |
| Native verified SCITT evidence can be consumed without becoming a computational verdict | Reverse adapter and composite/disclosure adapters | Always `NOT_EVALUATED` absent native VSTD verification |
| Exact artifact substitution is detected | Existing transplant tests plus `boundary_demo_result.json` | Mutated composition `FAIL`, reason `artifact binding mismatch` |
| Claim-coordinate and bound substitutions are detected even when subject `sub` stays equal | Derived Subjects parameter/bound tests | `NO_MATCH` |
| Public Derived Subjects vectors are implemented and tested | A.1–A.7 JSON and supplied deterministic-CBOR cases | Positive outputs exact; duplicate/order vectors rejected |
| Ambiguous subject mapping is not guessed | revision/semantic/missing binding tests | `NOT_ESTABLISHED` |
| Composite draft results remain profile results | composite `pass/fail/warning/unknown/missing/stale/conflict/not-applicable` tests | Distinct evidence condition; computational `NOT_EVALUATED` |
| Transformation evidence can be structurally valid yet insufficient | fixture asserts `mask`; separately observed disclosure contains unmasked value | State remains `ISSUER_ASSERTED`, not verified/non-exposed |
| Coverage reconciliation preserves uncertainty | `/2` count/outcome tests | indeterminate remains exception; `/1` rejected; exclusions not justified |
| Review primitives use established libraries | `review.py` and tests | RFC 8785 exact bytes, SHA-256, Ed25519 sign/verify; no bespoke crypto |
| Malformed/tampered/unsupported inputs fail closed | COSE mutation, duplicate JSON, malformed CBOR/base64, wrong key/alg/profile/version tests | Rejected at the relevant boundary |
| Resource exhaustion remains explicit | VSTD budget-zero, Derived Subjects input/count limits, review input/vector limits | UNKNOWN or typed resource-limit exception, never PASS |
| Revocation/supersession/conflict/freshness preserve native meaning | adapter/evidence profile tests and semantic table | No silent lifecycle upgrade |

## Strongest deterministic demonstration

Checked-in report:
`examples/scitt_interop/generated/boundary_demo_result.json`

```text
                                      ORIGINAL   MUTATED EXTERNAL ARTIFACT
SCITT Signed Statement signature      PASS       PASS (same statement)
SCITT inclusion Receipt               PASS       PASS (same statement)
SCITT evidence bytes identical        true       true
VSTD exact artifact composition       PASS       FAIL: artifact binding mismatch
```

Important interpretation: SCITT remains valid for the original signed statement.
The test does not claim the receipt refers to the mutation. It proves the relying
layer refuses an attempted transplant of authentic evidence to different bytes.

Stable internal digests from the report:

| Object | SHA-256 |
|---|---|
| Original artifact bytes | `39c442988b425a1e4cc7c6bb41d4fb35046dea61a5be3cdf39a582b054eae341` |
| Mutated artifact bytes | `7f02fae37eb628f9ad7c88e49c8d31146886fedc0a8fc460a466ff66165d435f` |
| Canonical application payload | `38a21c5d1a5aa9feb99626d7631a626d5b140f39486117a9954afb54ae2fb661` |
| COSE Signed Statement | `bf054204c40f1273c0abb260b0cdc91977585214ccaf59f937e7ecc21a4754dd` |
| COSE inclusion Receipt | `8e6c0d446c9c9bf52b5c0b05fda350bf192747d02f8f84973a8010da8fed12d6` |
| Native VSTD receipt canonical bytes | `10dace7e0fc4bbea53ee7e26965ae1e7b2f4b11e15e64b6d83ccf96742adbf41` |

## Failure-vector inventory

- changed artifact bytes or artifact role;
- changed claim ID, predicate parameter, or verification bound;
- wrong issuer, subject, payload digest, policy, VDS, or Transparency Service;
- SCITT-valid but VSTD witness invalid;
- SCITT-valid but VSTD checker budget exhausted;
- malformed/tampered COSE Signed Statement and Receipt;
- unsupported mapping/profile/draft/reconciliation version;
- duplicate JSON members and identifier encodings;
- malformed/noncanonical base64url and scoped-identifier framing;
- deterministic-CBOR duplicate/order/noncanonical input;
- composite unavailable, incomplete, stale, conflicted, unsupported-verifier, and
  undecided causes kept separate;
- revoked and superseded evidence;
- transformation issuer assertion contradicted by observed disclosure;
- reconciliation item/count/outcome inconsistency;
- canonically equivalent negative vector detected as a bad mutation vector;
- Ed25519 exact-message mutation and wrong key type;
- input byte/count/vector resource limits.

## Generated artifact file hashes

These are file-byte hashes, not a substitute for the internal domain-specific
digests above.

| File | SHA-256 |
|---|---|
| `boundary_demo_result.json` | `f1b6f234c9834cfb3bd8d608fd581d9dce49f6398df1ac8a88bf5b1e6b4f9126` |
| `issuer_public.pem` | `83f8ad0f93a735c453e22d0fc8806f85dcb9a13241a6b187187b62ff7638aa51` |
| `log_public.pem` | `3eeca3394de600aeb431d9f69914c66692dc63ebf9338ad947ba12d7979b4fed` |
| `receipt.cose` | `8e6c0d446c9c9bf52b5c0b05fda350bf192747d02f8f84973a8010da8fed12d6` |
| `registration_template.json` | `da1ae74813338a32adc82f9cfa9cba5c730fee07e23dd46d39fcd1a73b51634a` |
| `signed_statement.cose` | `bf054204c40f1273c0abb260b0cdc91977585214ccaf59f937e7ecc21a4754dd` |
| `transparent_statement.cose` | `ab52c3d383df55ea8d00d19231f6fb356a4e8a14621b8ff3b4ab000bf08ae100` |
| `verification_result.json` | `2f937ad2ba7005fe9c441586415914fafb551811e385e8f0526f016e5fbeb57b` |
| `vstd_receipt.json` | `3671efcc70109cc0c64f80e94e4054d317b429fb7fc6d9c45776d45a20539d8b` |
| `vstd_scitt_payload.json` | `9a4263dfb4db3a03964726e8d5656bf2cdec5561172f489ab724f8bd2a4132e3` |

## Current IETF source metadata

Re-queried from the live Datatracker on 2026-08-24. “Intended” below is kept
separate from actual process standing. In particular, an intended status written in
an individual draft header does not give that draft WG adoption or formal standing.
The complete source inventory, including adjacent documents, is in the
[crosswalk metadata ledger](VSTD_SCITT_CROSSWALK.md#exact-current-document-metadata-ledger).

| Exact identifier | Current revision / publication | Last updated | Actual process standing | Intended/category status |
|---|---|---|---|---|
| [`RFC 8785`](https://datatracker.ietf.org/doc/rfc8785/) | RFC; June 2020 | 2026-05-20 | Independent Submission-stream Informational RFC; not endorsed by the IETF and no formal IETF standards standing | Published Informational category |
| [`RFC 9942`](https://datatracker.ietf.org/doc/rfc9942/) | RFC; June 2026 | 2026-06-30 | IETF-stream Proposed Standard RFC | Published Standards Track category |
| [`RFC 9943`](https://datatracker.ietf.org/doc/rfc9943/) | RFC; June 2026 | 2026-06-30 | IETF-stream Proposed Standard RFC; product of the SCITT WG | Published Standards Track category |
| [`draft-le-scitt-derived-subjects-00`](https://datatracker.ietf.org/doc/draft-le-scitt-derived-subjects/) | `-00`; 2026-08-22 | 2026-08-22 | Active individual I-D; no stream, WG adoption, or formal IETF standards standing | Draft header: Informational; Datatracker intended RFC status: `(None)` |
| [`draft-nobuo-scitt-composite-evidence-verification-00`](https://datatracker.ietf.org/doc/draft-nobuo-scitt-composite-evidence-verification/) | `-00`; draft dated 2026-07-07 | 2026-07-06 | Active individual I-D; no stream, WG adoption, or formal IETF standards standing | Draft header: Standards Track; Datatracker intended RFC status: `(None)` |
| [`draft-dogru-scitt-disclosure-evidence-07`](https://datatracker.ietf.org/doc/draft-dogru-scitt-disclosure-evidence/) | `-07`; 2026-08-23 | 2026-08-23 | Active individual I-D; no stream, WG adoption, or formal IETF standards standing | Draft header: Informational; Datatracker intended RFC status: `(None)` |

## Specification-derived claims

- RFC 9943 Signed Statements/Registration/Receipts do not make arbitrary payload
  claims true: [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html).
- COSE Receipts prove selected VDS properties:
  [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html).
- The Derived Subjects algorithm, comparison states, limits, and A.1–A.7 public
  vectors are from the pinned individual
  [draft-le-scitt-derived-subjects-00](https://datatracker.ietf.org/doc/draft-le-scitt-derived-subjects/).
- Composite `pass` means evidence satisfies a selected verification profile and does
  not mean a payload is true; completeness may be unknown:
  [draft-nobuo-scitt-composite-evidence-verification-00](https://datatracker.ietf.org/doc/draft-nobuo-scitt-composite-evidence-verification/).
- Transformation Evidence is an issuer assertion, not proof it was applied or proof
  of non-exposure; `/1` reconciliation cannot be read as `/2`:
  [draft-dogru-scitt-disclosure-evidence-07](https://datatracker.ietf.org/doc/draft-dogru-scitt-disclosure-evidence/).

The last three documents are individual Internet-Drafts, not adopted IETF standards.

## Inferred claims

- The clean composition point is a domain-verifier result adjacent to SCITT
  signature/registration evidence, because RFC 9943 explicitly leaves application
  claim accuracy outside registration and VSTD already requires a native checker.
- Derived `sub` is appropriate for subject grouping but cannot be the complete VSTD
  claim coordinate. This follows from the executable same-subject/different-parameter
  counterexample.
- The most credible immediate community artifact is an implementation report plus
  test vectors, not a new Internet-Draft. This is a maturity judgment, not an IETF
  process fact.

## Proposed claims

- An experimental VSTD application payload profile may be useful if SCITT
  participants agree on media type/protected profile binding and graph layering.
- A future implementation report could contribute the Derived Subjects and
  authentic-receipt/unsupported-proposition vectors to a shared interop exercise.

## Unknown or externally blocked

- Signed local commits are current-state **authentication-blocked**: repository policy
  requires `git commit -S`, and GPG invoked `pinentry` for the reviewer's passphrase.
  No passphrase was available to this autonomous run; unsigned commit workarounds are
  prohibited. The coherent changes are therefore intentionally left unstaged and
  uncommitted for human review/signing. This is not an implementation/test blocker.
- Whether `INITIAL_A0_PAYLOAD` or `BOOTSTRAP_ADOPTION_PAYLOAD` remains available;
  assignment allocation is off-list.
- The exact assignment payload bytes, expected digests, vector pack, result schema,
  signature preimage/domain separator, KID form, proof-of-possession construction,
  and return instructions.
- Whether a native independent SCITT implementation accepts this payload/specimen.
- Whether SCITT participants agree with the proposed layer boundary or want a
  different profile-binding location.
- Production SCRAPI/Transparency Service interoperability and public anchoring.
- Any external review, adoption, authorization, endorsement, or publication.
