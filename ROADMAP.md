# Verifier Standard (VSTD) public technical roadmap

> **Acronyms:** Concise Binary Object Representation (CBOR); CBOR Object Signing and Encryption (COSE);
> grounded decision certificate (GDC); Internet Engineering Task Force (IETF);
> reduced instruction set computer (RISC); Boolean satisfiability problem (SAT);
> Supply Chain Integrity, Transparency, and Trust (SCITT);
> zero-identity/zero-knowledge (ZIZK).

TRUST is mechanism-earned forward artifact support; ROT is typed, time-indexed
degradation of current admissibility; and RUST is inverse-TRUST diagnostic traversal
toward recorded ancestors. They are formal semantic names, not acronyms or actor ratings.

**Status:** direction, not a promise of delivery or adoption
**Scope:** the public specification, reference implementation, and interoperability
surface only

**Reader context:** [`Concept guide and intellectual precedents`](docs/CONCEPTS_AND_PRECEDENTS.md)

## The near-term problem

“Speed superintelligence” is used here as an operational condition, not as a model
capability certification: when software agents propose, edit, execute, test, and publish
computational work faster than a person can inspect each intermediate step, a final
answer or green check becomes a weak review interface. The reviewer needs a portable
record of:

- the exact claim and coordinate;
- the evidence bytes, tool events, and transformation lineage that were observable;
- the checker and trust roots used;
- the time, memory, disclosure, and availability bounds;
- the conditions that produce `FAIL`, `UNKNOWN`, challenge, or degradation.

VSTD's intended role is to make that review object cheap to transfer, checkable outside
its producer within stated bounds, and capable of being overturned. It is evidence
infrastructure around fast systems—not proof that a system is aligned, safe,
conscious, superintelligent, or fully observed.

## The next question: what should we check first?

Verification is never free. A project can usually identify more claims, artifacts, and
dependencies worth checking than its available time, compute, evidence access, and human
attention can cover. Hiding that constraint does not remove it; it only makes the choice
of what went unchecked harder to inspect.

The intended next direction is straightforward for a newcomer:

1. record the available verification budget;
2. choose which check to run next under a declared policy;
3. record why that check was selected and what was deferred;
4. preserve the native verifier's actual result and VSTD claim boundary; and
5. observe whether the policy makes artifacts easier to check—or merely easier to game.

This is **bounded verification allocation**. A priority is a scheduling result, not a
truth result. “Check this first” does not mean “this is false,” “this is important in
every context,” or “everything else is safe.” Budget exhaustion leaves the deferred
surface explicit and unresolved.

The longer-term objective is a portable, verifier-neutral way to:

- allocate bounded verification work across different proof engines, domain verifiers,
  tests, reproduction procedures, and challenge routes;
- bind the policy, evidence, expected cost, downstream blast radius, and recorded reason
  for each allocation decision;
- measure **verification yield** without reducing it to solver time alone;
- make certificate-friendly, modular, replayable, and cheaply refutable artifacts easier
  to select and deploy; and
- expose feedback loops in which artifacts or adaptive systems change their behavior
  because they anticipate what will be checked.

The allocation policy is itself a versioned software artifact. It can therefore be
tested, challenged, meta-verified, and represented in VSTD-Graph alongside the artifacts
and verifier actions it influences. A stable feedback loop is not automatically a true
one: randomized challenges, counterevidence searches, dependency-aware updates, and
explicit `UNKNOWN` outcomes remain necessary to resist self-confirming verification.

This direction composes established work on
[bounded optimality](https://www.cs.cmu.edu/afs/cs/project/jair/pub/volume2/russell95a.pdf),
[active testing](https://proceedings.mlr.press/v139/kossen21a.html),
[cost-sensitive testing trees](https://proceedings.mlr.press/v32/cicalese14.html),
[proof-carrying code](https://people.eecs.berkeley.edu/~necula/papers.html), and
[certifying algorithms](https://www.sciencedirect.com/science/article/pii/S1574013710000560).
The roadmap does not claim those foundations as VSTD inventions. The research question
is whether VSTD can provide interoperable claim boundaries and portable result semantics
for their combined use across heterogeneous verification substrates.

## Vision board

```text
TODAY                         NEXT                          TARGET CONDITION
fast opaque result           result + bounded receipt      claims travel with challenges
green check only      →      PASS / FAIL / UNKNOWN   →     wrong claims degrade visibly
flat artifact list           provenance hypergraph         poisoned ancestry has blast radius
producer's own word          separate checker kit          multiple implementations can disagree
manual after-the-fact audit  policy-bound event capture    review scales with evidence, not rhetoric
```

The desired feedback loop is:

```text
claim → evidence → bounded check → publish → challenge → adjudicate → degrade or retain
  ↑                                                                        │
  └────────────────────── new evidence / corrected claim ──────────────────┘
```

No arrow in that loop upgrades one VSTD layer with another layer's evidence. Each
layer still requires its own evidence; the loop only carries results and challenges.

## Implemented 1.2 artifact-control foundation

[`standard/ARTIFACT_CONTROL.md`](standard/ARTIFACT_CONTROL.md) defines a mechanism beneath
the numbered layers: exact regular-file byte and path preservation, dual-algorithm
artifact-derived identity, an observable read-only payload-tree guard, finite readable
self-closing seals, external artifact/key anchor checks, and copy-on-write thaw descendants.
The mechanism is implemented through `vstd artifact` and the supported Python interface.

This is structural closure, not encryption, archival custody, semantic correctness,
trusted time, actor trust, or a VSTD layer result. The
[realm/time-capsule architecture](docs/REALMS_AND_TIME_CAPSULES.md) permits continuous,
discrete, causal, problem-space, branching, cyclic, and atemporal structures, but VSTD
1.2 does not yet define a realm receipt, continuity-law verifier, cross-realm mapping
verifier, or language-model transition verifier.

## Current experimental development tracks

This dated register records substantive work as of **2026-08-25**. A committed experiment,
passing test, or generated index is not normative, released, reproduced by a distinct actor,
or evidence of adoption merely because it exists. Profile manifests and the generated
[`experiments/INDEX.md`](experiments/INDEX.md) are the portable experiment register when
intentional experiment artifacts are present.

| Track | Public artifact | Current boundary | Next gate |
|---|---|---|---|
| SCITT interoperability | [`docs/standards/VSTD_SCITT_CROSSWALK.md`](docs/standards/VSTD_SCITT_CROSSWALK.md) | Experimental adapter, rerunnable real-COSE specimen with ephemeral keys, and adversarial tests; no IETF review or external interoperability result. | Independent implementation and interoperability result. |
| Artifact-first mechanism completion | [`experiments/artifact_first_mechanisms/experiment.json`](experiments/artifact_first_mechanisms/experiment.json) | Experimental event serialization, TRUST-transfer algebra, ROT derivation/propagation, RUST concentration/localization, complete trichotomy derivation, and specific unfinished optional proof backends under the already-governing ZIZK architecture. The bounded identity evaluator and tracked RISC Zero reference mechanism are under `examples/`. | Implement and falsify each mechanism without treating the governing orientation as contingent or creating actor-tied trust. |
| Workflow and allocation | [`docs/profiles/experimental-workflow.md`](docs/profiles/experimental-workflow.md) | Strict validator, verdict-neutral GitHub adapter, generated index, and allocation records; no optimality claim or independent consumer. | A second observable adapter and independent consumer. |

## Milestone 1 — make refutation the front door

**Exit evidence**

- `vstd demo` is installed, deterministic, and covered by conformance tests.
- Every flagship scenario includes the claim binding, exact specimen, observed checker
  result, and explicit claim boundary.
- A newcomer can run the demo and identify why each outcome is correct in under ten
  minutes.
- Public counterexample, ambiguity, implementation, and private-security routes are
  distinct and usable.

## Milestone 2 — separate checker kit

**Build**

- a language-neutral `VSTD4-GDC-1` byte-level test vector bundle;
- positive, negative, malformed, over-budget, and semantic-misbinding corpora;
- a checker implementer's guide that does not require importing this Python package;
- differential test instructions and a machine-readable conformance report.

**Exit evidence**

- at least one implementation maintained outside this repository reproduces the
  mandatory corpus outcomes;
- disagreements are preserved as public interoperability failures until resolved;
- no “independent” label is used merely because two entry points call shared logic.

## Milestone 3 — experimental-workflow and agent-work profiles

**Implemented in experimental profile 0.1**

- a platform-independent, non-normative experimental-workflow profile for questions,
  hypotheses, preregistration, interventions, observations, native-verifier results,
  budgets, amendments, challenges, and publication state;
- a GitHub adapter that maps issues, commits, workflow runs, artifacts, pull requests,
  and merges without treating repository state as a verification verdict;
- bounded verification-allocation records that preserve the policy, reason, budget,
  deferred surface, and native outcome without assigning truth by priority;
- deterministic canonicalization, repository-artifact binding, a generated experiment
  index, adversarial tests, a verdict-neutral checked-in specimen, and an
  artifact-first-mechanism dogfood manifest.

**Still build**

- an agent-harness specialization for observable user, agent, and tool messages;
- bindings for repository state, patches, file reads, commands, outputs, tests,
  failures, retries, and final claims;
- explicit serialization gaps for hidden prompts, inaccessible reasoning, and
  uninstrumented side effects;
- reference adapters that capture only context the harness actually exposes.

**Exit evidence**

- the SCITT, artifact-first-mechanism, and SAT tracks can be indexed through the same experimental-workflow
  vocabulary without changing their native verifiers or erasing their blockers;
- a GitHub merge remains an integration event rather than becoming a VSTD pass;
- the same trace can be checked by two separately maintained consumers;
- deleting or substituting a bound tool output changes the receipt digest or fails a
  declared rule;
- missing observability yields a named gap or `UNKNOWN`, never reconstructed fiction.

## Milestone 4 — challenge and degradation network

**Build**

- append-only challenge envelopes and adjudication records;
- transitive blast-radius computation over object and transformation nodes;
- freshness and availability policies for evidence that disappears;
- portable bundles for disconnected verification.

**Exit evidence**

- a revoked ancestor deterministically identifies affected descendants;
- a successful challenge cannot leave the original claim displayed as clean;
- restoring a claim requires new evidence and a new checked result, not deletion of
  the challenge history.

## Milestone 5 — corroboration without pseudo-independence

VSTD-5 remains draft until operating experience and actual outside participants exist.

**Exit evidence**

- witness identities and trust-root overlap are measurable;
- the protocol detects obvious shared-producer and shared-verifier dependence;
- claims of corroboration are made only after another party exists and acts;
- the project publishes limitations that remain after multiple witnesses agree.

## Adoption as verification, not marketing theater

Early progress is measured by externally inspectable events:

| Metric | What counts |
|---|---|
| Reproduction | an outside party reruns a published mechanism and reports the exact result |
| Refutation attempt | a concrete specimen, ambiguity, or boundary attack—not a reaction count |
| Independent implementation | a separately maintained checker with declared code and trust roots |
| Interoperability | two implementations exchange the same canonical object and report compatible outcomes |
| Challenge recovery | a claim visibly degrades and is later restored only through new evidence |

Stars, downloads, and mentions can describe reach. They do not establish correctness,
independence, interoperability, or adoption of the standard.

## Explicit non-goals

This roadmap does not promise to:

- certify general intelligence, alignment, intent, or moral status;
- reveal hidden model state or unobservable harness context;
- prove all physical execution has been recorded;
- replace sandboxing, signatures, identity systems, transparency logs, or domain
  truth tests;
- treat one layer's evidence as proof of another layer.
