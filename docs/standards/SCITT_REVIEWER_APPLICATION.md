# SCITT independent-reviewer candidacy package

> **DRAFT — DO NOT SEND.** Human review and explicit authorization are required.
> The public call was posted 2026-08-18. Assignment availability is **unknown**:
> applications and allocations are off-list, and no public closure was found on
> 2026-08-24.

Public source: [Independent technical review invitation](https://mailarchive.ietf.org/arch/msg/scitt/BOvdhIWlGPrm6VVeW5S8McmSjTM/)

The 2026-08-18 solicitation historically identifies
`draft-noa-scitt-ai-agent-receipt-00`. The current Datatracker revision is
`draft-noa-scitt-ai-agent-receipt-01` (last updated 2026-08-14). This application
keeps the assignment names from the solicitation while using the current draft as
technical reference material.

## A. Extremely short application

**Subject:** Independent reviewer — INITIAL_A0_PAYLOAD

Hello,

I would like to volunteer as an independent technical reviewer, preferably for
`INITIAL_A0_PAYLOAD`; I am also willing to review
`BOOTSTRAP_ADOPTION_PAYLOAD` if the first assignment is unavailable.

I am an independent researcher and the author/maintainer of VSTD and its `verifier`
reference implementation. My current work includes an experimental VSTD/SCITT
interoperability profile, exact artifact and claim-coordinate binding,
implementation and testing of the public Derived Subjects vectors, adversarial
mutation tests, and bounded PASS/FAIL/UNKNOWN semantics that keep evidence integrity
separate from claim authority. I have an executable review utility using RFC 8785
JCS, SHA-256, and established Ed25519 library primitives, plus real COSE Signed
Statement and inclusion-receipt fixtures. I have no known personal, organizational,
technical, or financial conflict affecting either assignment. I will personally
control the signing key and independently own the requested PASS/FAIL conclusion. I
would follow the supplied canonicalization, binding, vector, conclusion, and
signature instructions exactly and report any ambiguity rather than infer it.

The artifacts described below currently exist only on a local, uncommitted branch.
Repository links can be supplied only after human review, signed commits, and a
deliberate push.

Best,

Tyler

### Claim calibration

This application does **not** claim formal cryptographic-specialist credentials,
independent SCITT implementation status, production Transparency Service operation,
IETF endorsement, or prior standards-review appointment. It claims implemented use
of established cryptographic libraries, exact-byte testing, negative-vector work,
and evidence-boundary analysis visible in the repository.

## B. Technical credibility attachment

All entries below currently name local branch artifacts; none is claimed to be
public. Use links only after the local changes are reviewed, signed, and deliberately
pushed.

| Artifact | What it demonstrates | Reproducible command |
|---|---|---|
| `src/verifier/interoperability/scitt/adapter.py` | Deterministic VSTD payload, exact receipt/claim/bounds/artifact projection, strict SCITT evidence consumption, no semantic upgrading | `python -m pytest -q tests/test_scitt_interop.py` |
| `src/verifier/interoperability/scitt/derived_subjects.py` | Pinned `draft-le-scitt-derived-subjects-00` `Value -> BindingBytes -> sub`, JSON/CBOR admission, three-valued comparison, complete VSTD-coordinate side binding | `python -m pytest -q tests/test_scitt_derived_subjects.py` |
| `tests/test_scitt_derived_subjects.py` | Implementation and testing of the public A.1–A.7 positive/negative vectors; deterministic equality, artifact mutation, parameter mutation, ambiguity and resource-limit cases | Same command as above |
| `src/verifier/interoperability/scitt/evidence_profiles.py` | Loss-preserving composite and disclosure-evidence result adapters; distinct missing/stale/conflict/unsupported/budget/falsification states | `python -m pytest -q tests/test_scitt_evidence_profiles.py` |
| `tests/test_scitt_evidence_profiles.py` | Composite `pass` remains `NOT_EVALUATED`; transformation assertion can coexist with an unmasked disclosure; `/1` reconciliation rejected; exclusion/indeterminate preserved | Same command as above |
| `src/verifier/interoperability/scitt/review.py` | Pinned RFC 8785 canonicalization, SHA-256, Ed25519 sign/verify, positive digest and mutation-vector reporting; no bespoke cryptographic primitive | `python -m pytest -q tests/test_scitt_review.py` |
| `tests/test_scitt_review.py` | Duplicate JSON rejection, exact JCS bytes, digest mutations, exact-byte Ed25519 verification, wrong-key and resource-limit cases | Same command as above |
| `examples/scitt_interop/generated/` | Real EdDSA COSE Signed Statement, RFC 9162 SHA-256 inclusion receipt, public keys, deterministic VSTD payload/result, local-log limitations | `python examples/scitt_interop/demo.py verify --output examples/scitt_interop/generated` |
| `examples/scitt_interop/generated/boundary_demo_result.json` | Same authentic statement/receipt remains verified while reuse for mutated artifact bytes is rejected by exact VSTD binding | `python examples/scitt_interop/demo.py boundary --output examples/scitt_interop/generated` |
| `tests/test_scitt_crypto_example.py` | Tampered statement/receipt, malformed COSE, SCITT-valid/VSTD-invalid, resource-exhausted UNKNOWN, and authentic-receipt/artifact-mutation cases | `python -m pytest -q tests/test_scitt_crypto_example.py` |
| `docs/standards/VSTD_SCITT_CROSSWALK.md` | Current primary-source status ledger and exact semantic crosswalk | Documentation review |
| `docs/standards/SCITT_SEMANTIC_BOUNDARY.md` | Evidence-versus-authority boundary, composite comparison, Derived Subjects counterexample, disclosure semantics | Documentation review |

Recommended compact evidence command:

```powershell
python -m pytest -q `
  tests/test_scitt_interop.py `
  tests/test_scitt_crypto_example.py `
  tests/test_scitt_derived_subjects.py `
  tests/test_scitt_evidence_profiles.py `
  tests/test_scitt_review.py
```

## C. Reviewer execution checklist

### Before touching the assignment

- [ ] Obtain the exact assignment package, revision, expected digest(s), positive
      vectors, negative vectors, canonicalization rules, result schema, signature
      preimage, and submission channel from the organizer.
- [ ] Record immutable hashes of every supplied file before parsing.
- [ ] Record the assignment name and revision exactly; do not substitute a newer or
      similarly named payload.
- [ ] Confirm which steps are normative assignment requirements and which are
      reviewer diagnostics.
- [ ] Create a fresh isolated workspace; copy only the supplied public material.
- [ ] Create or select a reviewer-controlled Ed25519 key under an explicit custody
      policy. Tyler personally controls the key; never send or commit the private
      key and do not delegate custody.

### Exact-byte and canonicalization work

- [ ] Decode the supplied transport exactly as specified; reject duplicate names,
      malformed encodings, unknown algorithms, and unsupported versions.
- [ ] Canonicalize with the assignment-specified algorithm. If it says RFC 8785, use
      the pinned library and retain both original and canonical bytes.
- [ ] Calculate each required digest over the specified byte domain—not a guessed
      parsed object or pretty-printed form.
- [ ] Compare expected and actual digests byte-for-byte and record both.
- [ ] Verify all subject, payload, policy, chain, previous-record, key identifier,
      and cross-object bindings named by the assignment.

### Signature and authority checks

- [ ] Verify each signature with the exact algorithm identifier, key, protected
      headers, external AAD, detached payload rule, and signature structure supplied.
- [ ] Verify key identifiers and any identity manifest or proof-of-possession exactly
      as specified.
- [ ] State separately: cryptographic validity, binding validity, authorization or
      accepted-issuer policy, registration/inclusion, and payload/domain conclusion.
- [ ] Never report an authentic signature, record, or receipt as proof that the
      recorded real-world action occurred or that a computational proposition is
      true unless the assignment supplies and the reviewer executes that verifier.

### Positive and negative vectors

- [ ] Execute every supplied positive vector; retain input, expected, actual, and
      pass/fail result.
- [ ] Execute every supplied negative vector and confirm the required rejection
      stage/reason, not merely a final nonzero exit.
- [ ] Add diagnostics only after the supplied vectors: single-byte mutation,
      canonical-equivalent formatting, field removal/addition, wrong subject, wrong
      key/KID, wrong algorithm, stale/replayed binding, reordered collections, and
      resource-limit cases where applicable.
- [ ] Do not change a supplied vector to make it pass. Report ambiguity or an
      implementation/specification mismatch as a finding.

### Finding and conclusion

- [ ] Record environment, dependency versions, commands, elapsed time, hashes, and
      deterministic output artifacts.
- [ ] Classify each finding by exact requirement, observed behavior, security or
      interoperability consequence, and smallest reproducible vector.
- [ ] Form the requested `PASS` or `FAIL` only under the organizer's stated rule.
      Tyler independently owns this conclusion; do not delegate the decision or
      invent an “almost pass.”
- [ ] Preserve unresolved ambiguity as a finding; ask for clarification only through
      the authorized assignment channel.
- [ ] Build the exact requested review-result object and canonicalize/sign the exact
      specified preimage.
- [ ] Return conclusion, findings, signature, reviewer public key/KID, proof of
      possession, and custody description only in the requested form.
- [ ] Re-verify the final signature and all attachment hashes from a clean process
      before submission.

### Assignment-specific fields still pending organizer material

The public call does not publish the payload bytes, expected hashes, complete
positive/negative vector pack, result schema, signature preimage/domain separator,
required KID representation, proof-of-possession construction, or return channel
details. Those steps are **pending supplied material** and are intentionally not
fabricated here.
