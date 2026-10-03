# Verifier Standard (VSTD) polished-artifact admission

> **Acronyms:** command-line interface (CLI); JavaScript Object Notation (JSON);
> Secure Hash Algorithm 256-bit (SHA-256); Unicode Transformation Format, 8-bit (UTF-8);
> Verifier Standard (VSTD).

**Status:** experimental admission assessment version 1; polished-artifact issuance
is not implemented. No existing object is promoted by this specification.

## Meaning and present implementation

A **polished artifact/object** closes every declared applicable computational,
authority and relational object certificate, its wiring and dependencies, through
the nine distinct meta-tiers in [META_TIERS.md](META_TIERS.md). SECURITY is tier 9;
GOVERNANCE remains tier 8. Every internal objective needs its own proposition,
mechanism, scope and refutable evidence. A complete table of tier names is not a
complete objective inventory. Inapplicability requires independently admitted
evidence; an author cannot waive an obligation by labeling it not applicable.

Verification serves as a meta-programming language here by describing and checking
typed representations and their evidence obligations above the represented programs.
This is a bounded architecture, not universal correctness or proof that all relevant
properties of a real-world system have been discovered.

The implemented gate inventories all supplied objects and tier declarations, checks
finite typed composition, and replays the registered installed current-object objectives
under external selection. It reports native PASS, FAIL and UNKNOWN separately.
Exhaustive objective-inventory closure, authenticated inapplicability and authority,
and private-witness public proofs are not registered mechanisms in this admission
version. Consequently its aggregate cannot be PASS and `polished` is always false.
This is an executable assessment of prerequisites and gaps, not completed polishing.

## Retained inputs

`verifier-polish-bundle-1` has exactly `schema_version`, `objects`, and `certificates`.
`objects` is a nonempty list of canonical namespace records with exactly `object_id`,
`kind`, `payload`, and `operands`. `certificates` maps canonical `sha256:` digests to
the complete UTF-8 certificate text. The digest binds the exact encoded certificate
bytes; parsing and rewriting the certificate is not an equivalent binding.

`verifier-polish-request-1` is selected separately by the consumer and has exactly
`schema_version`, `root_id`, `collection_digest`, `bundle_digest`, and `requirements`.
The bundle digest binds exact file bytes. The collection digest uses the namespace
composition mechanism. The root must belong to that complete supplied collection.
Every supplied object, including non-root dependencies, needs a row at tiers 1–9.
Missing rows are explicit UNKNOWN gaps. Selection and digest binding do not authenticate
the consumer or prove that its chosen inventory is exhaustive.

Each requirement has exactly `object_id`, integer `tier`, `applicability`, `rationale`,
and `objectives`. Applicability is REQUIRED, NOT_APPLICABLE or UNKNOWN. The rationale
is nonblank bounded text. Non-required rows cannot carry objective assertions and
cannot discharge closure. Duplicate object-tier rows refuse admission.

Each objective has exactly `semantic_version`, `coordinate`, `request`, `policy`,
and `certificate_digest`. The coordinate must match its row's tier and represented
kind, except generic OBJECT objectives may describe another admitted kind. Native
requests and policies are external selections, not values selected from certificates.
Each registered route additionally binds its subject record and, where applicable,
the entire selected collection. Duplicate objectives refuse admission. Unknown
mechanisms remain UNKNOWN; a carried PASS or signature never supplies a checker.

Bounds are 32 mebibytes per bundle, 4 mebibytes per request or stored assessment,
64 objects, 64 objectives, and 32 mebibytes of cumulative certificate replay. One
mebibyte is 1,048,576 bytes. All row and workload bounds precede native replay.
Malformed, substituted, over-bound or conflicting input yields FAIL. Missing
retained evidence or mechanisms yields UNKNOWN. Native results remain scoped to
their own propositions; native failure yields aggregate FAIL.

## Assessment and independent replay

```sh
vstd polish catalog --json
vstd polish assess bundle.json --request request.json --json
vstd polish check assessment.json --bundle bundle.json --request request.json --json
```

The gate reads selected files and prints JSON or text. It does not publish, freeze,
seal, thaw, execute manifest commands or write a result file. Filesystem paths can
refer to network-backed storage; no network client or hosted availability check is used.

The assessment identifier is `verifier-polish-assessment-1`. Every result contains
`schema_version`, `status`, `polished`, `objective_inventory_closure`, `claim_boundary`,
`mechanism_digest` and `assessment_digest`. Successful input parsing additionally
reports exact input digests, root and collection, composition status, tier-inventory
status, applicability status, missing rows, objective results and remaining gates.
Malformed inputs have `reason=INVALID_OR_SUBSTITUTED_INPUT`. Unavailable files yield
an UNKNOWN diagnostic with `reason=INPUT_UNAVAILABLE`; that diagnostic is not a
replayable assessment and carries no assessment digest.

The mechanism digest binds installed assessment code, helper code and this specification.
The assessment digest hashes its canonical JSON before adding `assessment_digest`.
Neither digest authenticates historical execution. `polish check` recomputes the whole
result and compares canonical bytes; rehashing a forged status cannot pass. Its output
identifier is `verifier-polish-replay-1`, with REPRODUCED or REJECTED `replay_status`.
Exit 0 means catalog success; assessed or reproduced UNKNOWN exits 2, and FAIL or
replay rejection exits 1. There is no positive polished-artifact exit in version 1.

`applicability_status=PASS` means every required declaration is present and none is
waived; it does not establish the completeness or correctness of applicability.
`tier_inventory_status=PASS` means the declared object-by-tier rows are complete,
not that every internal objective is implemented or passes.

The catalog's slot inventory preserves its compatibility `coordinate` and
`mechanized_route` fields and adds `registered_objectives` for every installed
numbered objective in that slot. OBJECT facets therefore retain both `OBJECT-1.1`
and `OBJECT-1.2`. `coordinate_role` distinguishes a primary registered objective
from an unregistered slot placeholder; neither spelling establishes complete
coverage. `objective_inventory_closure` remains NOT_ESTABLISHED. Slot rationales
are planning context, not authoritative lists of numbered requirements, as
`rationale_status=PLANNING_CONTEXT_NOT_NUMBERED_REQUIREMENTS` records.

## Public checkability and lifecycle

A native replay may consume retained private witness bytes. Its observation is
`RETAINED_CERTIFICATE_REPLAYED_LOCALLY`; public checkability stays NOT_ESTABLISHED.
A public proof interface must separately bind the exact claim, protected evidence,
predicate, mechanism, public commitments, output, trust assumptions and limits.
Omitting the witness, publishing a digest, or attaching a signature does not establish
that an outsider can check the underlying proposition. Raw witnesses and exception
details are not echoed in assessments; output suppression alone is not a privacy proof.

Polished, frozen, sealed, thawed and published are distinct states. Freeze preserves
bytes; a seal closes the declared freeze under its mechanism; thaw creates a descendant
whose changed bindings need new assessment. Publication is a separately authorized
transport action. See [ARTIFACT_CONTROL.md](ARTIFACT_CONTROL.md).

ClaimGarden's legacy gated intake and its PENDING_REVIEW result do not admit polished
status. This assessment contract supplies no positive host admission: a future
versioned adapter must verify complete closure, public checkability and current
authority against its own independently selected policy before promotion.
