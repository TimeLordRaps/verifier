# Proposed IETF SCITT engagement package

> **DRAFT — DO NOT SEND.** Human review and explicit authorization are required
> before mailing-list, repository, author, meeting, or standards-body contact. This
> text claims no WG interest, adoption, endorsement, or assignment allocation.

## One-sentence introduction

I maintain VSTD, an implementation-backed bounded computational-verification layer,
and have built an experimental SCITT composition that keeps authentic registration
separate from the computational conclusion permitted by the exact evidence.

## One-paragraph technical introduction

VSTD names an exact computational claim coordinate, artifact/evidence and policy
roots, verifier implementation/fragment, resource bounds, and a checkable PASS,
FAIL, or bounded UNKNOWN artifact. The experimental, optional SCITT composition
carries a complete VSTD receipt in an RFC 9943 Signed Statement and consumes a
verified COSE Receipt as narrowly typed transparency evidence. The implementation
also reproduces the current Derived Subjects `-00` vectors, preserves the current
composite-evidence and disclosure-reconciliation result distinctions, and has
negative tests for artifact/coordinate substitution, malformed input, tampering,
revocation, supersession, conflict, missing/stale evidence, resource exhaustion, and
SCITT-valid/VSTD-invalid cases. SCITT remains the issuer/registration/transparency
layer; a native VSTD checker remains necessary for the computational proposition.

## Exact interoperability claim

> For one pinned experimental payload profile, the repository can (1) serialize a
> complete VSTD receipt deterministically, (2) bind it into and independently verify
> a real EdDSA COSE Signed Statement and RFC 9162 SHA-256 inclusion receipt from a
> local one-entry log, and (3) compose the two native verifier results only when
> payload, issuer, subject, artifact, claim coordinate, bounds, and lifecycle state
> match. A valid SCITT signature/receipt by itself always maps to
> `computational_verdict = NOT_EVALUATED`.

This is an implementation claim, not a production Transparency Service claim. The
local log is not publicly anchored; the experimental identifiers are not registered;
no independent SCITT implementation has yet consumed the fixture.

## Strongest supported positioning

> **SCITT supplies authenticated, transparently registered statements and receipts;
> VSTD constrains the bounded computational conclusion a relying party may draw from
> exact evidence.**

The alternative slogans are weaker:

- “SCITT gives evidence accountability; VSTD gives bounded computational claim
  semantics” is directionally correct but understates SCITT's cryptographic and
  registration-policy machinery.
- “SCITT can carry the evidence and receipt; VSTD specifies what computational
  conclusion that evidence permits” risks calling SCITT transport-only.
- “SCITT standardizes transparent statements; VSTD bounds what a verifier may
  conclude” is concise but omits receipts and exact-evidence composition.

## Substantive questions for SCITT participants

1. **Derived Subject versus full claim coordinate:** Is it consistent with the
   intended Derived Subjects architecture to keep `sub` stable across two claims
   about the same artifact while binding predicate, parameters, and evaluation
   bounds in the application payload/profile? The counterexample is
   `mode=exact` versus `mode=prefix`: same subject, different VSTD proposition.
2. **Composite result layering:** Should a domain computational result appear as a
   separately typed statement/result inside a composite evidence graph, rather than
   extending graph `pass` to mean application payload truth? What field should bind
   the exact domain-verifier profile and result artifact?
3. **Historical inclusion versus current admissibility:** What representation is
   preferred when a COSE Receipt remains valid historical inclusion evidence while
   a dependency is now stale, superseded, conflicted, or revoked? The prototype
   preserves both states rather than invalidating history.
4. **Closed-world declaration:** Where should a relying party declare that a supplied
   bundle is a permitted closed world? Without that declaration, the prototype
   refuses to treat absence of a revocation/conflict as evidence of completeness.
5. **Payload-profile binding:** For an experimental computational-verification
   profile, is a media type plus protected `sub` and exact payload digest sufficient,
   or should the verifier/profile identifier also be protected independently? The
   implementation keeps the full profile and coordinate in the signed payload and
   does not invent a new protected-header parameter.

## Concrete contribution offer

Offer a bounded implementation package, not a new standard demand:

1. implementation report with environment, commands, hashes, and known limitations;
2. VSTD/SCITT semantic crosswalk;
3. current Derived Subjects JSON/CBOR positive and negative vectors in pytest form;
4. real COSE Signed Statement/inclusion-receipt specimen and independent checks;
5. adversarial “authentic receipt, unsupported proposition” demonstration;
6. loss-preserving composite/disclosure result adapter and negative fixtures; and
7. if useful after review, a narrow experimental VSTD application payload profile.

## Mailing-list draft

**Subject:** Implementation report: bounded computational results composed with SCITT

Hello SCITT participants,

I maintain VSTD, an implementation-backed bounded computational-verification layer,
and have built an experimental SCITT composition that I would like to check against
the WG's intended architecture. The prototype carries a complete VSTD receipt in an
RFC 9943 Signed Statement, verifies a real COSE signature and RFC 9162 SHA-256
inclusion receipt, and separately runs the native VSTD checker. Its central rule is
that verified signature/registration remains `NOT_EVALUATED` for the computational
predicate; only exact composition of both native results can produce the bounded
VSTD conclusion.

The repository includes an implementation report, a crosswalk, current Derived
Subjects vectors, composite/disclosure semantic adapters, and negative cases for
artifact substitution, malformed/tampered evidence, missing/stale/conflicted or
revoked dependencies, resource exhaustion, and SCITT-valid/VSTD-invalid payloads.
The clearest demonstration keeps the same authentic Signed Statement and inclusion
receipt verified while attempting to reuse them for mutated artifact bytes; SCITT
integrity remains valid for the original statement and VSTD rejects the stronger
attempted conclusion.

I would value correction on three design points: (1) whether `sub` should remain a
subject-grouping identifier while predicate/parameters/bounds stay in the
application profile; (2) whether domain-verifier results should remain separate
typed results inside composite verification rather than extending graph `pass`; and
(3) how best to represent valid historical inclusion alongside stale, superseded,
conflicted, or revoked current evidence.

The specimen uses a local one-entry log, is experimental/non-normative, and has not
yet been consumed by an independent implementation. I am offering test vectors,
code, and an implementation report for architectural feedback—not requesting
adoption or a new WG item.

Links: [insert only after human review and publication]

Best,

Tyler

## Standards-maturity decision

The next step is **B — implementation report**, followed by **A — discussion** on
the questions above. These are sequencing labels, not prestige ranks.

| Candidate | Verdict now | Reason |
|---|---|---|
| A. Discussion only | Useful after the implementation report is linkable | Questions now have executable counterexamples rather than abstract prose. |
| B. Implementation report | **Recommended immediate contribution** | It is fully supported by local code/tests and asks the community to validate the layer boundary. |
| C. Interoperability profile | Premature | No independent implementation or agreed field/profile placement yet. |
| D. SCITT payload/statement profile | Premature | Media type/protected profile identifier and relationship to current payload-binding work need feedback. |
| E. Bounded computational-verification Internet-Draft | Not warranted yet | A draft now could duplicate current individual work and freeze VSTD-specific vocabulary before interop feedback. |
| F. Other: test-vector contribution | Ready in parallel | Derived Subjects and negative boundary vectors are the lowest-cost technically useful artifact. |

### Internet-Draft threshold

Reconsider an outline only after:

1. at least one independent/native SCITT implementation consumes the fixture;
2. SCITT participants validate the layer split and subject/claim-coordinate model;
3. the payload media type/profile/protected binding is agreed;
4. graph completeness, lifecycle, and result-code mappings have reviewed semantics;
5. a second implementation can reproduce the vectors without repository-specific
   knowledge.

Until then, the best standards artifact is an implementation report plus test
vectors. VSTD should become smaller by reusing RFC 9943/9942, SCRAPI, COSE/JCS, and
any accepted subject/payload/graph profiles instead of recreating them.

## Human pre-send checklist

- Recheck the Datatracker and reviewer-call status on the send date.
- Review every public link against the exact branch/commit that will be published.
- Run the evidence-ledger commands from a clean checkout with the `scitt` extra.
- Confirm the checked-in hashes and boundary demo output.
- Confirm no private paths, credentials, private keys, emails, or operational plans.
- Describe every individual I-D as work in progress without WG adoption.
- State local-log, experimental-identifier, and no-independent-implementation limits.
- Do not imply SCITT is required for VSTD or that either layer supplies arbitrary
  truth, zero knowledge, anonymity, authorization, safety, or compliance.
- Do not send until explicitly authorized.
