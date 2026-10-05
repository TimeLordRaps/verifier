# Changelog

> **Acronyms:** 64-bit Arm instruction-set architecture (ARM64); artificial intelligence (AI);
> Advanced Micro Devices (AMD); application programming interface (API); Amazon Web Services (AWS);
> benchmark specification graph (BENCH); Concise Binary Object Representation (CBOR);
> continuous integration (CI); command-line interface (CLI); conjunctive normal form (CNF);
> CBOR Object Signing and Encryption (COSE); verifiable execution environment (ENV);
> grounded decision certificate (GDC); Hypertext Transfer Protocol Secure (HTTPS);
> Internet Engineering Task Force (IETF); Java unit test report format (JUnit);
> JavaScript Object Notation (JSON); model reproducibility specification (MODEL);
> nondeterministic polynomial time (NP); Python Package Index (PyPI);
> reduced instruction set computer (RISC); Boolean satisfiability problem (SAT);
> Secure Hash Algorithm 256-bit (SHA-256); Secure Hash Algorithm 3 256-bit (SHA3-256);
> generative simulation specification (SIM);
> dataset integrity and lineage (DATA);
> training run specification (TRAIN);
> certificate composition operator (HYPER);
> instrumented agent observation surface (HARNESS);
> agent trajectory bounded by one observation surface (AGENT);
> one agent situated in one simulation (BOT);
> zero-identity zero-knowledge token (TOKEN);
> computational verifier engine integrity and bounds (VERIFIER);
> retained physical-device and resource records (HARDWARE);
> Supply Chain Integrity, Transparency, and Trust (SCITT); Secure Shell (SSH);
> Coordinated Universal Time (UTC); Verifier Standard (VSTD); ZIP archive format (ZIP);
> zero-identity/zero-knowledge (ZIZK).

## Unreleased

## 2.0.0a1 - UNRELEASED

**Release name: The grounded certification release.**

- Add twelve executable grounded domain adapters: dataset integrity and lineage (DATA),
  execution environments (ENV), benchmark specification graphs (BENCH), training run
  specifications (TRAIN), model reproducibility specifications (MODEL),
  generative simulations (SIM), instrumented agent observation surfaces (HARNESS),
  agent trajectories bounded by one such surface (AGENT), one agent situated in one
  simulation (BOT), one zero-identity zero-knowledge token holding descending from
  one birth token (TOKEN), computational verifier engine integrity and bounds (VERIFIER), and retained hardware inventories, containment, reservations and measurement envelopes (HARDWARE). An AGENT certificate cannot establish more than its bound
  HARNESS declared observable; a claim resting on a declared gap or an undeclared channel
  is `UNKNOWN`. A BOT certificate establishes the correspondence its parts cannot: that
  each retained observation is the simulation's own projection and each replayed action
  is the agent's own invocation. A TOKEN certificate establishes that one retained
  holding is internally consistent and was issued under keys the checker admitted, and
  nothing about who holds it. A VERIFIER certificate can establish content-bound toolchain identity,
  bounded native proof-instance checking and repeated local kernel evaluation. It cannot
  establish producer execution, general soundness, resource enforcement or bootstrap authority
  from declarations. Explicit admission now supports Windows checker-owned native
  replay with committed-allocation/time/work bounds and an externally selected
  exact-scope signer plus independent finite Boolean recomputation. Unsupported
  platform, evidence or trust admission retains `UNKNOWN`. Their 57 cumulative domain checks replay retained
  computations with external request/policy binding, strict certificate replay,
  bounded work, and preserved `UNKNOWN`. Add `certification domain-catalog`,
  `domain-assess`, and `domain-check`, four additive schemas and twelve runnable specimens.
  Domain depth remains separate from object and Graph numbered-profile conformance;
  see [native coverage and exclusions](src/verifier/standard/DOMAIN_GROUNDING.md).

- Add `vstd gate init`, `plan`, `run` and `check` for reusable local command pipelines:
  explicit argument arrays, dependency ordering, deadlines, bounded output, owned child
  cleanup and receipts bound to selected input bytes. Missing scanner inputs and malformed
  archives fail closed; shared-key attestation checks reject unsigned downgrade and
  contradictory statuses. Receipt integrity does not establish execution authenticity.
  See [gate automation](docs/GATE_AUTOMATION.md).

- Bind into the mechanism digest of `vstd polish` every module that a registered
  current-object route can execute, and the standard document named for it. Two route
  modules, five executed helpers, three package initializers and seven standards could
  change without changing the digest that a polish assessment records. A test now walks
  the imports of the route table and changes each file in turn, so a route added later
  must be bound. Digest values of earlier polish assessments no longer match.

The release name centers exact claim/evidence binding, bounded certificate checking,
and evidence-bound assessment. It does not establish conformance for an artifact or
declare the experimental mechanisms complete. See the
[release framing and profile distinctions](docs/V2_CANDIDATE.md#release-name-and-grounded-certification).

### Current kind-specific governance, security and pinned coverage

- Extend the configured signed namespace-admission objective from `OBJECT-8.1`
  to exact `<kind>-8.1` selection across all 26 admitted kinds. Preserve default
  OBJECT registration and wire meanings; replay compares canonical values so
  numeric aliases cannot substitute for selected wire fields. Public keys,
  quorum policy and evaluation time remain external selections.
- Add one typed-subject receipt-association objective per kind at `<kind>-9.1`,
  except `RECEIPT-9.3`. Bind the exact retained subject, sole receipt subject
  operand and selected native finite-chain entry. Existing receipt-chain and
  issuer-signature objectives retain their separate meanings.
- Add `vstd polish coverage` and experimental `assess_polish_inventory` for a
  separately pinned finite numbered requirements inventory. Match exact subject,
  applicability, objective, mechanism and evidence selections before deriving
  declared coverage from native results. Aggregate status remains FAIL or UNKNOWN;
  inventory authority, exhaustive applicability and polished issuance remain
  unestablished. Planning slots are not completed tiers.
- These source and specification changes invalidate selected installed-mechanism
  bindings; consumers must requalify policies and evidence against the intended
  artifact. No legal authority, actual enforcement, issuer authenticity from
  unsigned association or complete tier conformance is implied.

### Grounded certification across object profiles

- Define 47 obligation coordinates across all five object numbered profiles,
  preserving the existing fourteen VSTD-4 rungs and receipt identifiers.
- Execute exact obligation bindings under a checker-selected mechanism admission
  policy; derive per-obligation, per-profile and cumulative results without
  suppressing missing prerequisites, `UNKNOWN` or refutation.
- Add strict request, policy and certificate formats with bounded embedded evidence,
  specification/implementation commitments and offline replay against an external
  expected request. Add `vstd certification catalog`, `assess` and `check`.
- Provide six bounded native adapters and a runnable partial-certification example.
  Other obligations require explicitly admitted domain mechanisms; a registered
  mechanism or complete catalogue is not evidence that those obligations hold.

### A loop that attributes no transition to the agent is `UNKNOWN`

- `exogenous_transitions` could name every simulation transition, leaving an empty step map
  and a BOT `PASS` that held the agent answerable for nothing. Such a loop now stops at the
  alignment check (`BOT-2.1`), so observation and actuation stay `UNKNOWN` too. A step map
  that names records while nothing is attributed still contradicts the declaration and is
  `FAIL`. `implementation_digest()` moves, so every domain policy issued before this change
  must be readmitted.

### Level 6 -- disclosure bounds on every domain object

- Add a sixth level to each of the seventeen domain objects, coordinate
  `<object>-6.1`-`6.6`: 102 new obligations bounding what a
  certificate of that object may **emit**, and to whom. The object axis and the Graph axis
  do not receive one -- both are corroboration ladders, and disclosure has no rungs.
- **Level 6 is a level, not a twelfth object.** Four of its six rows state the same
  proposition at every object; only `6.1` (what this object emits) and `6.5` (what
  composing it reveals) are object-specific. An object contributes rows that differ; a
  level contributes the same row everywhere, and `tests/test_domain_obligations.py`
  asserts exactly that partition.
- Three properties separate it from every other level, and each is a row. It is decided at
  **every emission** rather than once at certification (`6.4`), so a certificate can stop
  being admissible without the object changing. It is the only level that is **not
  monotone under composition** (`6.5`): disclosure is the **join** of the operands rather
  than bounded by them, so two certificates each strictly within bound can compose to one
  that is not -- stated in general at `HYPER-6.5`, where it is the exact converse of the
  non-increase property `HYPER-2.2` establishes for strength. And it **cannot move a
  verdict** (`6.6`): a disclosure bound never changes a computational verdict, neither
  upward nor downward, and a redaction that moves one makes the certificate malformed
  rather than more private.
- Because `6.6` holds, level 6 is **excluded from the rung totals and the composition
  lattice**, which count reachable evidence states: a level that by its own statement
  cannot change what is established is not evidence, and counting its 5 positions per
  object as rungs would inflate every reachability figure the grid publishes. The ladder
  strip stays five wide -- it is what a certificate *climbs*, and a disclosure bound is not
  climbed. 599 corroboration obligations and 102 disclosure obligations now make
  701 in all, and the suite re-derives both halves separately.
- All 102 rows are specified with **no mechanism** and report `UNKNOWN`, never
  `PASS`: no adapter runs at emission time and no observer model is established anywhere in
  the implementation, so a pass here would be a claim nothing supports. Level 6 therefore
  adds no module to `verifier.domains` and **does not move** `implementation_digest()`,
  which reaches the adapter sources, the registered checks and `DOMAIN_GROUNDING.md` and
  none of the three -- so no domain policy bound to it is invalidated by this change. The
  digest is not published as a literal here: it moves with every adapter edit, so a value
  written into a changelog is stale before the release it describes.

### TRAIN's adapter was misfiled under HYPER

- **`TRAIN`'s behavioural adapter was misfiled under `HYPER`, and the catalogue was
  corrected to match the misfiling instead of the other way round.** `CHECKS` and `SCOPES`
  were each keyed by 9 objects with no `TRAIN` entry, so object-scoped resolution read all
  14 of `TRAIN`'s behavioural mechanism names as naming a check in no family, and they were
  cleared. The checks existed: `configuration`, `checkpoints`, `lineage`, `updates` and
  `training` were keyed under `HYPER` because the module implementing them was still called
  `hyper.py`, left over from before `HYPER` was formalized as the composition operator.
  `verifier.domains.hyper` is renamed to `verifier.domains.train` and `CHECKS["HYPER"]` to
  `CHECKS["TRAIN"]`, and all 14 names are restored verbatim -- each one's requirement is the
  description of the check it names. `TRAIN` reports 25 of 35 mechanized, and the rename
  brought the domain axis to 205 of 626. Two of the five names are also check names on
  other objects -- `configuration` is ENV's and `lineage` is DATA's -- so resolution stays
  scoped to the obligation's own object, which is what made the misfiling visible rather
  than what caused it.
- **Certifiable is not the same property as grounded**, and conflating them is what let
  this through. `build_domain_certificate` rejects any domain absent from `CHECKS`, so
  `HYPER` could never be certified at all -- it was not partially grounded, it was
  unreachable -- while the grid published it as the most heavily mechanized object on the
  axis. New `CERTIFIABLE_OBJECTS` and `UNCERTIFIABLE_OBJECTS` name the real partition,
  which has three parts over 17 objects rather than two: the certifiable objects,
  `HYPER` catalogued with statics and adaptation mechanisms that do execute, and six
  ungrounded with no mechanism anywhere.
- **A mechanism name is a promise that something executes it.** The suite now resolves
  every name against the registered checks of that obligation's **own** object, and asserts
  `CERTIFIABLE_OBJECTS` against both `CHECKS` and `SCOPES`. Resolution is object-scoped
  deliberately: a name that resolves under a different object resolves to the wrong check,
  which is the exact shape this defect took. Unlike the ungrounded-object defects recorded
  above, this one was always mechanically checkable -- nothing checked it.
- No obligation is removed. The rename moves `implementation_digest()`, which keys every
  adapter source by its module name and hashes the catalogue, so every domain policy
  issued before it must be readmitted.
- **A training run's architecture is a `GRAPH` operand.** `TRAIN` is
  `HYPER(VSTD, MODEL, DATA, ENV, SIM, BENCH, GRAPH)` indexed by a `GRAPH-1` recorded
  lineage, so `GRAPH` holds two roles: the index is the order the data was consumed in, and
  the operand is the architecture of the model or algorithm being trained. `TRAIN-6.1` now
  enumerates the architecture, which the certificate already emitted, and `TRAIN-6.5` adds
  the join the architecture makes with the optimizer contract -- the whole recipe, which
  supports membership inference without the corpus. The Graph axis has no vocabulary for an
  architecture yet, so it still travels in `TRAIN`'s own evidence and no `GRAPH` certificate
  over one can be built. `implementation_digest()` does not cover the obligation catalogue,
  so it does not move; `domain_obligation_digest()` does.

### The actor-identity family: HUMAN, ROLE, COLLECTIVE, IDENTITY and ACTOR

- Catalogue five objects for the parties a claim can be about, each carrying the same six
  levels every domain object carries: `HUMAN` (36 obligations), `ROLE` (35),
  `COLLECTIVE` (32), `IDENTITY` (39) and `ACTOR` (38) -- 180 in all. `IDENTITY` is
  **relational**: it binds a bearer to a role rather than certifying a substrate of its own.
- **The bearer of a role is a sum of exactly two classes, `HUMAN` or `BOT`**, declared at
  `ROLE-1.5` as a property of the seat and not of any occupancy of it. `AGENT` is not
  admissible as a bearer: it certifies a trajectory bounded by one harness, which is not a
  party that can answer for a decision, so admitting it would have made every
  accountability floor dischargeable by a program.
- Three statics rows exist to stop the family being read as more than it is. `HUMAN-3.6`
  states that no composition yields a human; `ROLE-3.6` that a class is not its occupants;
  `COLLECTIVE-3.1` that a collective has no decisions of its own. A graph of roles is not
  a party, and the catalogue says so rather than leaving it to be inferred.
- All five are **ungrounded**. No adapter executes any of their 180 obligations, so every
  one is specified with no mechanism and reports `UNKNOWN` -- never absent, and never
  passed. They are specification surfaces, and this release does not claim otherwise.

### TOKEN, the zero-identity zero-knowledge token

- Catalogue `TOKEN`, normative in [`standard/ZIZK_TOKENS.md`](src/verifier/standard/ZIZK_TOKENS.md):
  76 obligations over six levels and 24 rungs, the deepest ladder on the domain axis. A
  token is exactly one of three kinds -- birth, aging or lifetime -- which are one
  identity's lifecycle rather than three independent formats.
- Add 14 `statics:` checks at tier 3 and 14 adaptation checks at tier 5, so both of
  those tiers execute in full. Each statics check was exercised on both paths: it
  passes on a constructed evidence fixture and refutes on a tampered one. The
  preimage check **records** a search that found no preimage rather than passing on it.
- **Add `TOKEN`'s behavioural adapter, so `TOKEN` is certifiable.**
  `verifier.domains.token` replays a retained holding in the cumulative checks
  `inventory`, `tenure`, `leases`, `signatures` and `closure`, from evidence of its own:
  the tokens, the epoch trace and the status observations. It refolds tenure from the
  birth commitment without opening it, resolves every lease to its parent grant and
  refuses any step that widens scope, window, invocations or caveats, verifies Ed25519
  signatures only under issuing keys whose bytes the checker policy admits, and reports a
  status observation that is absent, stale or within the clock skew of the schedule as
  `UNKNOWN`. Rows that need evidence it does not retain -- the commitment's opening,
  withheld fields, consumed invocations, attenuation without the issuer, third-party
  discharge, presentation and reissuance -- stay unmechanized. Without the `seal` extra
  the signature check reports `UNKNOWN`.
- `ADAPTER_PENDING_OBJECTS` named the reason `TOKEN` was grounded without being
  certifiable, separately from `OPERATOR_OBJECTS`, because the two are not the same
  residue: the composition operator `HYPER` has no substrate of its own and can never
  have an adapter, while `TOKEN`'s residue was dischargeable by writing one. It is now
  discharged, and the constant stays, empty. The new module joins the `verifier.domains`
  tuple, so `implementation_digest()` moves and every domain policy issued before it
  must be readmitted.
- The ZIZK Prime Invariant governs it: an actor identity never upgrades a computational
  verdict. `TOKEN-3.5` states it -- elapsed tenure is a quantity of time and confers no
  scope -- and the `authority` statics check executes it; `TOKEN-3.9` separates holding a
  token from being the party it was issued to.

### The meta-tier grid, the relational objects and the VSTD-NAMESPACE

- Publish the meta-tier grid in [`standard/META_TIERS.md`](src/verifier/standard/META_TIERS.md): every
  verifiable object carries the same five tiers -- facets, dynamics, statics, closure and
  domain adaptation -- at the coordinate `<NAME>-<tier>.<m>`. `<m>` is a **depth**,
  not a count: it is the longest prerequisite chain inside one profile, so independent
  obligations are cleared at one rung rather than at several. 386 rungs over
  ninety-five profiles; the remaining 213 of 599 catalogued obligations are nameable
  and unreachable as an `<m>`, and a certificate naming one of them is malformed.
- Title the namespace of these objects the **VSTD-NAMESPACE**. `NAMESPACE` is deliberately
  not itself a member of the `<NAME>` set, so `VSTD-NAMESPACE-1.1` does not parse. A wire
  identifier such as the `schema_version` string `verifier-data-1` is not a coordinate in the
  grid and is not renamed to match it; pinning readers would break.
- Partition the domain objects into **grounded** and **ungrounded**, and name the
  **relational** ones -- `GRAPH`, `HYPER`, `OWNER` and `IDENTITY` -- which hold between
  certified objects instead of certifying a substrate of their own. `GRAPH` carries
  its own axis; the other three sit on the domain axis.
- Add `OWNER`, a holding between a certified actor and a certified object, typed by
  the `ACTOR` certificate. It is relational and **ungrounded**: no
  adapter executes it, so all 36 of its obligations are specified with no
  mechanism and report `UNKNOWN` -- never absent, and never passed. Its closure profile
  carries an accountability floor, so a chain of discharge-duties that nobody answers for
  is not closed.
- The three obligation namespaces stay disjoint and separately digested:
  47 object, 28 Graph and 626 domain coordinates,
  701 in all. `DATA-4.2` never aliases `4.2` or `GRAPH-4.2`, and extending one
  catalogue provably cannot move another.
- The `.m` ordinals are a **topological order**, and `tests/test_obligation_topological_order.py`
  now holds them to it: every prerequisite resolves, no dependency edge crosses a rung
  boundary, no edge runs from a higher ordinal to a lower one, and the numbering is dense
  from 1. Measured over all 701 obligations and 847 edges, and the guard checks that it
  still sees every axis rather than passing on an empty scan.
- Every numeral the grid publishes -- depths, rung totals, obligation counts, the
  unreachable remainder and both composition-lattice figures -- is re-derived from the
  catalogued dependencies by `tests/test_meta_tier_cardinality.py`, so a figure that stops
  being true fails the suite instead of standing as prose.

### Breaking: object coordinates are spelled bare

- **Removed the `VSTD-` prefix from every object coordinate.** A coordinate is now its bare
  object name and nothing else -- `DATA-1.1`, `OWNER-4.5`, `GRAPH-3.2` -- where each was
  previously written with the prefix in front of it. 1,286 occurrences across 101 files.
  ALL-CAPS is the namespace marker, so the prefix was carrying no information the name did
  not already carry.
- Ten specification files are renamed with it: the five Graph specifications in each of the
  two mirrors lose the prefix and become `GRAPH-1.md` through `GRAPH-5.md`. Any link or
  path pinning the old filenames breaks. Packaging globs `specifications/*.md`, so the
  renames carry into the wheel with no manifest edit.
- The prefix survives in exactly two places, both where a bare spelling would say less:
  `VSTD-1` through `VSTD-6`, the base abstract object's own tiers, where a bare numeral
  names nothing; and the title **VSTD-NAMESPACE**, where a bare `NAMESPACE` collides with
  the two other things that word already means in this repository.
- **Wire identifiers are untouched.** The lowercase `schema_version` strings -- `verifier-data-1`
  and its siblings -- are a different namespace that happens to share a prefix. Renaming one
  to match the convention would break every reader that pins the string.
- Add `scripts/check_namespace_closure.py`, which closes the namespace at eighteen objects
  and fails on any surviving prefix outside those two cases. It reads the object set rather
  than prose, so a new name cannot enter by being written down somewhere. Four of the
  renamed coordinates were **built at runtime** from an f-string over the object name and
  so were invisible to a byte sweep; the gate resolves names the same way. `TRAIN` is
  one of the eighteen: it is a composition and a member both, and what it is composed of is
  recorded in `COMPOSITION_OF`. Being written over other objects is a property an object
  has, not a reason it is not one.
- Rename the release acceptance keyword to **`acceptance-clearance`**. The previous spelling
  was minted inside the object namespace without ever being declared an object, and it rode
  a head that genuinely is one -- so every sweep shaped around invented names went straight
  past it, and it had never once been used on a pull request. Only the spelling moved; the
  mechanism is unchanged, and it remains the sole thing binding a human's approval to the
  promotion-record digest, since GitHub stamps a review with a commit but knows nothing of
  the record. `scripts/check_pr_policy.py` parses the new keyword verbatim, so this changes
  what a maintainer types to accept a release.

### Breaking: the verifier-actor-binding-1 wire object is withdrawn

- **Removed** `verifier-actor-binding-1`, its JSON schema (`vstd-actor-binding-1.schema.json`)
  and the `ActorBinding` model. The token shipped in 1.5.0, so this is a breaking change
  for any producer emitting it.
- It is superseded by the composition `HYPER(ACTOR + the bound object)`. The
  composition is strictly stronger on every axis the token was weak on: the token's `kind`
  was a closed enum of two, its `subject_id` was an untyped string that could not name a
  certified object, and it carried no verdict, no operands and no closure condition.
- The supersession **derives the ZIZK Prime Invariant instead of declaring it**.
  `HYPER-3` makes the weakest operand the composed ceiling, so an actor can never be
  represented as possessing a stronger truth about an object than the object itself
  supports. Prohibited inferences 13, 15 and 16 collapse into the operator the same way.
- `OWNER-1.1` is retyped accordingly and now binds a `ACTOR` certificate. The
  published text had already named it as the one line that would be retyped on absorption.
- This puts `OWNER` **inside** the composition lattice, so the two gated reachability
  figures in `META_TIERS.md` fall: operands-positive from
  360,121,040,618,342,315,750,640 to 343,872,709,682,315,103,844,560, and operands-complete
  from 2,310,167,730,389,958 to 206,159,635,176,678. An unconstrained ladder inflated them.
  `HYPER` is now the only ladder outside every composition edge, because it is the
  operator rather than a composed object.
- Section 3 of `ZIZK_TOKENS.md` is titled "The Three-Token Zero-Knowledge Lifecycle"
  and carried four subsections. Birth, aging and lifetime are one identity's lifecycle; the
  binding was the dyadic one bolted onto them. The heading is now true.

### Experimental component declarations and bounded local checks

- Add draft environment, benchmark, dataset, graph, training-lineage, model-risk,
  and generative simulation representations under `verifier.corrigibility`.
  These are non-normative candidates; their names do not establish conformance to
  existing numbered profiles. See [candidate boundaries](docs/V2_CANDIDATE.md).
- Check supplied trace replay, predicates on finite traces, projected trace
  distance, and supplied agent observation/action bounds. Missing prerequisites
  preserve `NOT_ESTABLISHED`; these checks are not inductive proofs, universal
  bisimulation, physical containment, or authenticated distributed consensus.
- Preserve `UNVERIFIED` for containment declarations. Physical attestation,
  preemption, and unboxing proof mechanisms remain unimplemented. Benchmark
  witnesses cannot obtain `SOLVED` from a self-reported validity flag.
- Add `vstd publish` with local and remote Claim Garden transports from the
  pending publish-command branch, plus a required optional grammar-constraint
  test job. Neither is evidence of package publication or hosted candidate checks.
- Require the submitting publisher identity and credential before claim transport;
  bind storage responses to the exact claim and retained receipt, accept consistent
  new or deduplicated storage, and preserve the human-review publication boundary.
- Preserve zero required runtime dependencies and existing command aliases.
  The draft compatibility identifiers and migration limits are documented.
- Add the experimental `verifier.environments` namespace: strict definition, instance
  and run records, nonexecuting binding assessment, explicitly selected evaluation,
  inert packaging, and three disclosed specimens. No supported top-level export or
  receipt format changes, and every assessment reports `NOT_ESTABLISHED` conformance.
  See [environment foundations](docs/ENVIRONMENTS.md).

### Captured provenance omits the producer's local paths and remote credentials

- Newly captured provenance no longer serializes the producer's absolute repository path.
  `local_repository_path` stays in the record for wire compatibility and now holds the
  portable root marker `.`.
- The recorded Git remote origin keeps only scheme, host, port and path. User names,
  passwords, query strings and fragments are dropped. A remote written as
  `user@host:path` is recorded as `ssh://host/path`; a local, rooted, network-share or
  `file:` remote is recorded as `LOCAL_REMOTE_REDACTED`; an address the parser cannot read
  is recorded as `REMOTE_REDACTED`. Records captured before this change are not rewritten.

### Experimental selected-validation, validation-loop and geometry-constraint modules

- Add experimental direct modules `verifier.interoperability.selected_execution`,
  `validation_loop` and `geometry_constraints` with runnable examples
  (`examples/selected_validation`, `examples/geometry_constraints`,
  `examples/scitt_native_interop`). They are not facade exports and are not part of any
  tagged release. The recorded Python and Go comparison in the last example covers one
  fixed corpus and is not an independent-operator result.

### The Pages per-file bound follows the component-package storage limit

- Raise the per-file bound of the Pages builder and of the deployment checker from
  8,388,608 to 33,554,432 bytes, the size the component-package loader already admits.
  The stored reference package retains every public source byte, so it grows with the
  source and had nearly reached the old bound. The total-size and file-count bounds are
  unchanged, and a new test requires a package at the loader's limit to build and verify.

### Artifact-network wire vocabulary and relation uniqueness

- Narrow the standalone `verifier-silo-assessment-1` schema to the six-axis result
  vocabulary that the combined schema and the Python decoder already admitted, and
  retain one rejection case per excluded token in the negative wire corpus. The
  standalone schema, combined schema and decoder now share one exact narrow result
  vocabulary. Reject duplicate canonical typed-relation records in `SiloCommit` and
  in the `verifier-artifact-network-1` schema (`uniqueItems`). Relations with equal
  type, source and target now order by canonical record bytes instead of input
  order, so two relation sets that differ only in input order serialize identically.
  These checks establish only the bounded local rejection behavior they execute.

## 1.5.0 - 2026-09-18

### Zero-Identity / Zero-Knowledge (ZIZK) Actor Identity Architecture

- Normative three-token specification (`standard/VSTD-ZIZK-TOKENS.md`) and schemas (`vstd-birth-token-1`, `vstd-aging-token-1`, `vstd-lifetime-token-1`, `vstd-actor-binding-1`).
- Enforce the ZIZK prime invariant: actor identity never substitutes for, upgrades, or shortcuts independent artifact verification.
- Provide zero-identity offline evaluation engine and comprehensive adversarial audit harness blocking 16 prohibited inference classes and 6 attack vectors.

## 1.4.2 - 2026-09-17

### Diagnostics and Verification Modernization

- Route `scripts/check_pages_deployment.py` failure diagnostics to standard error so a failing run explains itself in the log instead of inside the redirected coordinate file.
- Diagnose Pages promotion guard failures by printing the observed mismatch to standard error before exiting.
- Terminology and wire modernization: reinforce that VSTD-1 and VSTD-2 operate on ladder-level profile identifiers (`VSTD-1`, `VSTD-2`) rather than pre-ladder legacy aliases.

## 1.4.1 - 2026-09-15

### Documentation

The package's executable surface, schemas, wire identifiers, and declared results are
unchanged by this release. Every claim about maturity, boundaries, and unresolved
obligations stands exactly as it did at 1.4.0.

- Add `docs/USE_CASES.md`, which states ten situations with the mechanism that
  addresses each one, a runnable path, and what the mechanism leaves
  unestablished, followed by a table of situations the project does not address.
- Add `docs/tutorials/SEAL_AN_ARTIFACT.md`, which carries a freeze, seal, thaw,
  and status sequence through to its adversarial branches, including the
  `THAWED_DIRTY` verdict and an expected-identifier mismatch.
- Add `docs/tutorials/PUBLISH_A_SILO.md`, which publishes an experimental
  artifact-network silo, exports and rebuilds it byte for byte, and shows the
  canonical member ordering a wire record must already satisfy.
- Add `docs/PYTHON_API_GUIDE.md`, which organizes the supported exports by task
  and separates the four ways a bound proposition returns something other than
  `PASS`.
- Correct the release the installation, first-receipt, walkthrough, hosting, and
  continuous-integration instructions pin, so a reader installs and fetches the
  released version rather than its predecessor.
- Advance the pinned documentation mirror to the 1.4.0 release commit and bind
  the new guides, whose routes exist only in the repository edition, to the
  edition that actually contains them.

## 1.4.0 - 2026-09-13

### Experimental artifact-network interoperability

The package version does not promote experimental interfaces to supported compatibility
or change the project's alpha maturity. Source grounding, an actual deriver's self-status,
source relation and boundary correctness, global-cycle validity, stronger completeness,
runtime correspondence, and general composed authority axiom agency remain open obligations.
The finite mechanisms below retain their declared bounds and `UNKNOWN` results.

- Add content-addressed publisher silos, signed heads, key continuity, signed
  directories, deterministic export/rebuild, and a host-neutral push request.
  Reconstructibility, derivation closure, self-derivation, explicit-kind
  completeness, silo grounding, and authority axiom agency remain independent
  result axes.
  Self-derivation uses a fixed interpreted structural mechanism; census
  completeness requires an exact typed denominator across every declared
  category. Authority axiom agency requires exact alpha identity, while local
  extensions and unsupported bindings remain `UNKNOWN`.
  Silo grounding separately checks that the exact authority coordinate and its
  closed finite model are necessary and ground-reachable; it does not imply
  that reachable states preserve the agency floor. Compositions require their
  own full census and six-axis assessment; schema
  validity, discoverability, and signatures do not establish artifact
  correctness, real-world identity, authority, or deployed interoperability.
- Add experimental finite typed-formation production, independent checking,
  retained-silo inspection and portable receipt replay, with source-level
  obligations explicitly separate from finite syntax and byte retention.
- Add a separate bounded authority-composition checker for an exact selected
  asynchronous-interleaving model product. Package retention, catalog discovery,
  detection, planning and readiness remain nonexecuting; no source proof,
  runtime correspondence, general agency or six-axis status upgrade is implied.
- Add opt-in strict `network compose --require-finite-authority-composition`
  qualification: require exact selected inputs, the legacy composition admission,
  and the finite product checker together. Preserve both reports, all residual
  obligations, and the unchanged no-flag diagnostic and stored receipt semantics.

### Post-release clarification

- Clarify that `current-candidate evidence`, `final-main publication evidence`, and
  `unreleased source has passed it` in the immutable version 1.3.0 release notes describe
  the pre-publication review coordinate. Version 1.3.0 was published from tag `v1.3.0` at
  commit `adc0415ea653376ed3f4c146a84daac1f72913f6`; subsequent commits remain unreleased
  descendant source even while package metadata still reads 1.3.0. This clarification
  does not rewrite the tagged changelog or published release notes.

## 1.3.0 - 2026-09-08

### Integration contract preparation

- Carry each selected stored implementation's declared package dependencies into exact
  package-qualified planning prerequisites. Readiness no longer omits those obligations;
  retained dependency artifacts do not establish resolution or installation. Changed plans
  require fresh authorization-declaration bindings. Missing package bytes remain
  `NOT_ESTABLISHED`, and independently checkable plan substitutions remain `INVALID`.
  Registry-only planning and stored-format identifiers are unchanged.
- Define certifier as an explicit certificate-issuance capability, distinct from proving,
  checking and issuer authority. Existing relation, mechanism and native-contract metadata
  carry that capability without changing the closed component-kind enumeration or adding
  an unevidenced native integration. Supported analysis/comparison and experimental
  catalog, package, planning, readiness and topology interfaces remain distinct.
- Separate platform test intent from exact recorded observations and current-candidate
  evidence. Preserve platform skips, the pre-retarget observation coordinate, and the
  requirement for fresh integration and final-main publication evidence.
- Read release-verification Git blobs in one bounded raw-object batch, preserving exact
  path, byte and digest comparisons while avoiding one process launch per file. Reject
  malformed or misbound responses and retain rejection of archive export substitutions
  or omissions; no generated archive replaces the raw Git-byte comparison authority.
- Exclude local benchmark, type-checker and linter caches from the public presentation
  scan. Generated tool state is neither a publication surface nor stable input to release
  claim checks.

### Explicit graph topology interpretations

- Add experimental graph-bound topology contracts and `vstd data topology`: distinguish
  simultaneous Boolean equations from explicitly declared backward-time relations.
  Report self-reference, cyclic groups, forks, joins and disconnected components separately
  from bounded equation and clock-offset consistency. Paradox candidates remain annotations;
  unsupported semantics and exhausted bounds remain `NOT_ESTABLISHED`. No physical causation,
  receipt conformance or mechanism-earned support follows from these diagnostics.
- Register the typed checker for exact nonexecuting planning and configure its tests on all
  four existing platform coordinates. New registry/package/plan digests require fresh bindings;
  historical run evidence does not qualify this added component. Existing receipt formats and
  cyclic-assurance admission guards are unchanged. See [topology interpretation](docs/GRAPH_TOPOLOGY.md).
- Repair a dependency traversal that falsely reported a cycle in an acyclic branching graph;
  preserve genuine cycles, self-reference and deep-graph handling.

### Artifact awareness semantics

- Define artifact awareness, awareness relations, awareness boundaries and confidentiality
  of awareness. Separate actual awareness, permitted awareness and potentially inferable
  awareness, including indirect disclosure through composed artifacts.
- Surface prohibited awareness inferences in existing inspection, analysis, planning and
  readiness diagnostics. Permission does not establish knowledge; withholding direct access
  does not establish non-inferability.
- Add an experimental exact-graph-bound analyzer for finite observer-relative knowledge
  closure across composed higher-order interfaces. Conjunctive hyperpaths preserve the
  all-premise derivation; exact supported traversal is `FAIL`, incompatible relevant rule
  evidence remains `CONFLICTED`, missing evidence or exhausted bounds remain `UNKNOWN`, and
  `MATCH` requires complete bounded closure of the declared model. This is not an awareness
  tracker, universal non-inferability proof, runtime enforcement, authorization or actor
  attribution. Expanded diagnostics and the added catalog component require fresh package,
  plan and platform evidence. Receipt identifiers and the stored-package format are unchanged.
- Bind observer, interface, rule and completeness evidence to the exact graph digest;
  require interface sources and graph-backed rule inputs/outputs to match the strict graph
  snapshot exactly. Caller-selected identifiers and emitted relationship metadata can
  themselves disclose information, so analyzer contracts and reports inherit the source
  graph's confidentiality requirements.
- Bind complete fact records at observer, interface and rule support points; retain typed
  seed evidence and exact graph-backed steps in concrete witnesses. Use an explicit
  goal-directed bounded traversal schedule, while preserving `UNKNOWN` whenever its
  firing or depth limits prevent completed closure.

### Stored verifier-like components

- Add experimental `VSTD-COMPONENT-PACKAGE-1`: a bounded, self-contained JSON format
  retaining exact implementation artifact bytes, a strict catalog 1.1 registry,
  literal entry-point bindings, dependency declarations, and unsigned descriptive
  publisher/license metadata. Canonical package and artifact digests bind those bytes
  and declarations; they do not establish native correctness, authentic authorship,
  executable dependency completeness, or permission to execute.
- Add nonexecuting save/load/inspection functions, `vstd components inspect`, and
  `vstd surface analyze --plan --package` with optional expected package digests.
  Unknown formats, duplicate keys, broken bindings, tampered content, nonportable
  artifact names, and resource-bound violations fail closed. Loading never extracts,
  installs, fetches, or invokes a stored implementation.
- Bind package-aware plans and execution-readiness preflight to the exact revalidated
  package bytes, not only its registry. Changed payloads invalidate the plan binding;
  caller-supplied authorization declarations must bind the exact package-aware plan.
  Missing package bytes remain `NOT_ESTABLISHED`. Registry-only planning stays explicit,
  and these checks neither authenticate authority nor grant permission to execute.
- Add a source-snapshot exporter for the 19 first-party catalog entries and portable
  format specimens. Public hosting and native-runtime qualification remain separate
  gates; this stored-format foundation is part of the v1.3.0 interoperability scope.

### Surface analysis and experimental interoperability planning

- Add a strict zero-dependency VSTD-2 geometry loader, stable top-level modeled-surface
  analysis API, and deterministic nonexecuting `vstd surface analyze` command. The loader
  rejects duplicate keys, non-finite numbers, unknown fields, invalid types, and broken
  geometry references before analysis.
- Add an explicitly experimental `verifier.interoperability` planning facade for
  immutable, domain-neutral component descriptors and registries plus deterministic,
  registry-digest-bound candidate plans. Keep the catalog and planner names outside the
  supported top-level `verifier.__all__` boundary. Catalog schema 1.1 separates the
  VSTD-2 planning-surface coordinate from schemas actually accepted by each native entry
  point; strict 1.0 migration preserves planning matches without inventing native input
  compatibility.
- Populate a first-party planning catalog with 19 exact implementation entry points across
  12 explicitly counted catalog grouping labels, and expose it through the nonexecuting
  `vstd surface analyze --plan` path. The denominator is not a count of independent or
  external native verifiers.
- Add a runnable non-critical sorted-grocery-list example that produces two exact
  candidates and leaves three self-closure holes unmatched without invoking its checker.
  Planning is not validation execution: component execution, evidence collection,
  post-execution reanalysis, safety, and critical-domain readiness remain unsupported or
  unestablished. Modeled closure is bounded to the supplied geometry.
- Add explicit `examples/` and `experiments/` directory maturity guidance and a
  component-by-component platform-interoperability evidence matrix.
- Add a non-critical executable proof-producing-solver to proof-checker composition with
  exact formula, proof, implementation, registry, and component-entry bindings. The
  checker rehydrates the canonical transition bytes and rejects modified proof or catalog
  coordinates before checking. The serialized transition also binds the current producer
  and checker implementation digest, and malformed canonical formula structures return a
  deterministic rejection instead of escaping the typed result. Forged-proof,
  wrong-formula, truncated-proof, transition-mutation, and bound-exhaustion tests remain
  fail-closed. Together with the existing
  SCITT example, this provides two bounded composition geometries without claiming actor
  independence, external interoperability, or safety.
- Qualify the cryptographic SCITT example against the exact installed `scitt-cose==0.2.2`,
  `cbor2==6.1.4`, and `cryptography==50.0.0` distributions before native calls. Record the
  statement/receipt verification entry points and direct dependency versions in the local
  result while keeping them out of the producer-signed payload and native component
  catalog. These coordinates observe one verifier runtime; they do not authenticate its
  packages, identify the producer, or establish independent interoperability.
- Add an experimental declaration-bound cross-geometry diagnostic with deterministic
  witnesses for explicit `VERIFIED` versus `FALSIFIED` judgments and cycles in dependencies
  declared acyclic. Missing shared identity and indeterminate judgments remain
  `NOT_ESTABLISHED`; malformed bindings are `INVALID`. This is structural analysis, not
  Boolean satisfiability analysis or evidence of physical truth, safety, or conformance.
- Add an experimental nonexecuting execution-readiness preflight that binds an exact
  analysis, plan, and registry to native-input digests, planned result-to-evidence mappings,
  evidenced prerequisite resolutions, a caller-supplied authorization decision, and a
  mandatory post-execution reassessment contract. `READY` establishes only internal
  completeness of those declarations; it neither executes nor authorizes a component.

### Cross-platform comparison

- Add a supported bounded comparator and `vstd compare-platforms` command for VSTD-1
  generic-run receipts. A declaration alone earns no result: `PASS` requires one
  canonically intact receipt per declared operating system, matching non-platform
  bindings, and matching declared result projections. Preserve comparable disagreement
  as `CONFLICTED`, incomplete or non-comparable evidence as `NOT_ESTABLISHED`, and
  malformed or contradictory evidence as `INVALID`.
- Bind Python implementation and machine identity into newly captured comparison
  declarations. Legacy receipts retain their historical canonical-digest semantics but
  cannot establish comparison without this additive environment binding; a mismatch
  between bound and reported environment data is `INVALID`.
- Add native GitHub-hosted Linux, Windows, and Intel macOS observation jobs for the
  portable generic example and require their aggregate diagnostic in the protected
  repository-check gate. Make the example's declared JavaScript Object Notation outputs
  use explicit line-feed bytes so Windows text translation cannot create a false portable
  surface. Extend release-artifact byte comparison to macOS. These checks
  do not establish universal portability, native-execution attestation within the
  receipt, semantic correctness, or actor independence.
- Add a separate complete Python contract matrix for Linux x86-64, Windows x86-64,
  macOS Intel, and macOS ARM64, including the optional artifact-seal and cryptographic
  SCITT profiles. Its diagnostic artifact binds the pull-request head and base, executed
  checkout, runner image, operating system, machine, interpreter, run identifier, and
  attempt before installation; its JUnit report preserves platform-specific skips and the
  available raw evidence is retained after failure. Emit report bytes with explicit
  platform-neutral line feeds, reject contradictory JUnit suite counts and non-exact
  environment records, and bind the raw environment-document digest. The release workflow requires an exact successful push run
  on the protected default branch, reconstructs all four reports from their raw environment
  and JUnit evidence, and attaches an attested deterministic platform-evidence ZIP with its
  own internal digest manifest. Configuring this matrix is not evidence that the unreleased
  source has passed it.

## 1.2.0 - 2026-09-01

### Public surface and integrations

- Restructure the public first-view path around one bounded project description, one
  deterministic demonstration, one canonical maturity table, skeptical claim limits,
  contributor routes, and release/citation boundaries; align Pages and package metadata
  without changing normative or serialized-receipt semantics.
- Normalize the public architecture as a verification complex of named closure
  coordinates and cumulative numbered profiles; reserve VSTD-4 rung, candidate depth,
  verification order, compatibility level, and checker-cost tier for their distinct uses.
- Add experimental workflow profile 0.1 with deterministic canonicalization, strict
  validation, bounded work-allocation records, additive amendments and challenges,
  explicit unresolved horizons, and verdict-neutral platform events.
- Add a normalized GitHub adapter for issues, commits, workflow runs, artifacts, and
  pull requests. Successful workflows and merges retain `verification_effect = NONE`
  unless a separate native result is explicitly mapped through a bound VSTD receipt.
- Add `vstd experiment validate` and `vstd experiment github-events` as offline,
  verdict-neutral entry points. Repository artifacts are explicitly `NOT_CHECKED` with
  exit code 2 unless their root is supplied.
- Add a machine-readable schema, checked-in verdict-neutral specimen, generated
  experiment index, adversarial tests, and a runnable offline example.
- Add a generated CLI/API reference page and presentation gates that reject stale
  reference or experiment-index content.
- Clarify VSTD's role as a verification-domain language and interchange layer that
  preserves, rather than replaces or strengthens, native verifier results.
- Add the experimental SCITT adapter, rerunnable real-COSE specimen with ephemeral keys, explicit semantic
  boundary, and adversarial composition tests without claiming IETF review or payload
  truth from registration.
- Surface zero-identity/zero-knowledge (ZIZK) artifact-first TRUST as governing
  architecture, publish the bounded RISC Zero reference mechanism and exact recorded
  public proof artifacts, and keep only unfinished mechanisms experimental while
  preserving unresolved horizons and native-system authority.
- Bind the recorded RISC Zero proof to the image produced from the tracked guest and
  locked toolchain in the governed offline verifier, rather than accepting source/proof
  correspondence from a neighboring historical image identifier.
- Formally distinguish TRUST as mechanism-earned forward artifact support, ROT as typed
  time-indexed degradation of current admissibility, and RUST as an inverse-TRUST memetic
  causal backtrace toward recorded ancestor states. None is actor-tied trust or a scalar;
  reachability alone never infers guilt, responsibility, or causal localization.
- Present current reports, schemas, module descriptions, and examples under the full
  VSTD-1 and VSTD-2 numbered-profile identifiers; remove retired partial-profile object identifiers from
  active readers and add a regression preventing their return.
- Add normative artifact-control mechanism version 1 with exact-byte file/directory
  freezing, SHA-256 plus SHA3-256 artifact-derived identities, observable read-only
  guards, readable finite self-closing Ed25519 seals, external anchor checks, and
  copy-on-write thaw descendants. Sealing is not encryption and supplies no actor trust,
  semantic correctness, trusted time, or numbered VSTD profile result.
- Document multi-temporal realms, discrete and continuous coexistence, causal and
  problem-space partial orders, atemporal versus temporal capsules, explicit cross-realm
  mappings, and future constrained language-model transition verification without
  claiming continuous mediation, inference-law implementation, or textual truth.

### Claim boundaries and validation

- Require `thawed_artifact_status` and `vstd artifact status` to verify an actual supplied,
  cleanly sealed parent and every recorded parent coordinate before returning
  `THAWED_CLEAN` or `THAWED_DIRTY`. Sidecar-only agreement is now `NOT_ESTABLISHED`; even a
  verified current match does not authenticate the historical copy operation or external
  parent continuity.
- Preserve final filesystem-entry identity during artifact creation: freeze refuses
  symbolic-link sources, and bundle, thaw-descendant, and sidecar outputs refuse every
  preexisting lexical entry, including dangling symbolic links, without claiming universal
  race-free filesystem security.
- Require authoritative freeze-manifest, payload, seals-container, and seal-envelope
  members to have ordinary lexical types; linked external or in-bundle targets cannot lend
  bytes to bundle closure, while verified outer read aliases and ordinary hard-link
  byte-and-path semantics remain explicitly distinct.
- Remove the live SimulacraBench rehearsal and its front-door promotion; the repository
  never contained or reproduced the submission, hosted image, hardware, or protected
  evaluation identified by that name.
- Correct generic-run wording: digest validation is an integrity check, external
  references remain unattested until dereferenced and verified, same-path output
  extraction is not independent verification, and unverified determinism is `UNKNOWN`.
- Publish a Pages guide index and enforce language, title, viewport, main-region, skip-link,
  image-alt, labelled-navigation, generated-reference, and local-link checks in CI.
- Preserve explicit ordered-list starting numbers in generated Pages so procedures split
  by code blocks retain their source step numbers instead of restarting at one.
- Require CodeQL security-extended Python analysis in the protected repository-check
  aggregate with only read access to content and write access to security results.
- Fail closed on malformed generic-run receipts, publish their exact schema, and dispatch
  `VSTD-1` by its required receipt profile.
- Package every normative specification, verify byte identity, and smoke-test the built
  wheel outside the source checkout so installed specification bindings cannot silently
  become unavailable.
- Bind the bundled checker to VSTD-1, record actor and execution separation explicitly,
  and never infer independent actors from a historical field name, repeated runs, or
  matching results.
- Reject self-promoted independence even when every supplied status and digest agrees;
  the generic-run compatibility path never derives `EVIDENCED` from serialized references.
  The distinct VSTD-5 path reruns all seven separation propositions and does not upgrade
  the legacy generic-run fields.
- Require the real optional SCITT/COSE cryptographic example in the protected
  repository-check aggregate
  rather than allowing its dependency-gated tests to disappear from the base matrix.
- Close generic-run control structures while retaining the released refutation-extension
  map, make common receipt commands honor `--json`, and lock `validate` as an
  integrity/profile check rather than a claim verifier.

### Graph and conformance semantics

- Add a zero-dependency evidence execution core that resolves and rehashes exact evidence
  bytes, pins a registered mechanism implementation digest, enforces byte/item bounds,
  reruns the mechanism, and preserves `PASS`, `FAIL`, or `UNKNOWN` under explicit trust roots.
- Add an evidence-bound VSTD-4 path and replayable receipt form. Compatibility
  `vstd4_depth` remains a `NOT_ESTABLISHED` candidate; only exact passing VSTD-1/2/3 and
  fourteen-rung mechanisms plus an accepted kernel witness admit VSTD-5.
- Implement the VSTD-5 reference mechanism and receipt: seven evidence-bound separation
  dimensions, duplicate-witness/evidence refusal, exact admitted-certificate and
  corroboration binding, typed binding/identity/separation/corroboration errors,
  disagreement preservation, embedded evidence, and offline result recheck. Independence
  fails closed on any identity or separation defect without parsing error-message text.
  Witness identities and assertions serialize separately and in order, so duplicate,
  orphan, missing, and reused-identity error inputs remain replayable instead of collapsing
  during receipt construction. Keep permissive malformed-input assessment distinct from
  portable receipt admission: the builder now raises unless the strict schema and complete
  verdict-material evidence coverage hold, and the rechecker applies the same zero-dependency
  gate before replay. The rechecker also compares the complete carried VSTD-4 entry, and
  `corroboration_class` is mechanism-bound rather than relabelable metadata. This does not
  claim a real external witness or independent implementation; a positive observation with
  unresolved independence is overall `UNKNOWN`.
- Add evidence-bound Graph profile computation and replay. The compatibility `graph_level`
  path remains caller-supplied; the new path reruns every member, ancestor, and reached-edge
  rating mechanism bound to the exact Graph, members, collection, and claim before profile
  1–5 can report `ESTABLISHED`. Profile zero remains `NOT_ESTABLISHED`.
- Add `VSTD-GRAPH-ASSURANCE-1` and `AssuranceLedger` for hash-chained edge-local TRUST, ROT, RUST,
  challenge-ledger projection, additive conflict declaration/resolution, structural RUST concentration,
  explicit causal localization, and bounded artifact-relative BLAME/GUILT propositions.
  Each TRUST event binds one exact transformation, its inputs/output, the historical Graph,
  and prerequisite TRUST events; current eligibility recursively fails closed when any bound
  dependency degrades or conflicts. Duplicate paths remain set-valued, historical graph bytes
  remain immutable, and topology alone earns no causal or moral conclusion. BLAME establishes
  bounded responsibility or material contribution. GUILT is not BLAME in the opposite
  direction: it composes separately bound responsibility, exact scoped-obligation
  applicability, and same-obligation violation components, then binds their exact event
  digests. One compound mechanism may emit all three component evaluations in one invocation;
  an opaque combined pass or decorative obligation string remains `NOT_ESTABLISHED`.
  Localization binds one exact passing RUST event and descendant-deviation proposition.
  Neither result establishes actor morality, reputation, automatic legal liability,
  innocence, exoneration, obligation satisfaction, or absence of hidden contributors.
  Status-conflict resolution projects the
  selected state into current admissibility; arbitrary resolved predicates remain blocked.
  The current runtime has no general non-status admissibility-effect mechanism. RUST follows
  historically recorded contributing ancestry even when current lifecycle state excludes a
  route from TRUST. New construction, evidence-bound Graph establishment, and assurance
  propagation require globally disjoint artifact/transformation identifiers so an untyped
  `subject_id` cannot ambiguously name both; the frozen `VSTD-DATA-0.1` reader retains its
  original two namespaces.
  Add complete offline event replay,
  current TRUST filtering, and deduplicated descendant reassessment discovery.

- Preserve incompatible Graph assertions as evidence-linked conflict records and label
  rating-derived Graph profile numbers as `CALLER_SUPPLIED` candidates with conformance `NOT_ESTABLISHED`.
- Classify the current VSTD-4 candidate-depth calculation as a structural result over
  caller-supplied rung references with conformance `NOT_ESTABLISHED`; reject that
  candidate at the VSTD-5 entry gate even when its candidate depth is 14.
- Label compatibility Graph 2–5 candidates consistently while separately presenting the
  implemented evidence-bound reference paths. Bind complete challenge-ledger state into an
  additive current Graph view without mutating history.

### Release and maintainer controls

- Mark 1.2.0 metadata as an unreleased release candidate, omit any fabricated release
  date, and require the exact tagged checkout to have `TIME.md` set to `Status: CLEAR`.
- Move the immutable-release setting check before tag creation in the documented release
  sequence and enforce it again in the tag workflow, so a disabled setting stops
  publication rather than producing a mutable release.
- Make package/reference status identify VSTD-5 as the highest exposed project
  specification with an evidence-bound reference mechanism, without claiming a real
  independent witness, and require finalized release metadata in the tag workflow.
- Publish the architecture ownership map linking normative documents, runtime validators,
  schemas, and conformance tests.
- Document the five-As human traversal over existing receipt, Graph, hardware, certificate,
  reproduction, and SCITT machinery without adding a serialized receipt format; reject duplicate Graph
  identifiers and reproduction-fidelity states inferred from declarations, matching verdicts, or
  mismatching runs.
- Restore the three non-overlapping operating controls: `AGENTS.md` for automated work,
  `HUMANS.md` for human five-As reasoning, and `TIME.md` for current repository
  contradictions. Development may record `OPEN`; the exact tagged checkout must be
  `CLEAR` before publication.
- Replace the developmental profile-numbered generic-run container with required neutral
  `assessment_context`; preserve its mechanism, bound, commitment, and refutation
  coordinates without carrying a VSTD-4 conformance field.

## 1.1.3 - 2026-08-22

- Canonicalize source ZIP timestamps in UTC and remove host ZIP metadata, so the
  same Git coordinate produces byte-identical source archives on Windows and Linux.
- Canonicalize generated wheel and source-distribution newlines, archive member
  order, modes, timestamps, and ownership. Rebuild wheel `RECORD` after normalization
  and use compression-independent ZIP members plus a stable `ustar`/gzip container.
- Normalize common HTTPS and SSH spellings of the Git origin before recording the
  public repository coordinate in a release manifest.
- Require CI to build the complete release artifact set independently on Windows and
  Linux and fail the conformance gate unless every resulting byte is identical.
- Record that `v1.1.2` remained a signed, tested, and attested GitHub-only release:
  its protected PyPI deployment was cancelled after cross-platform build differences
  were detected, before any Python distribution was uploaded.

## 1.1.2 - 2026-08-22

- Rename the import package `verifiable` to `verifier` and the distribution
  `verifiable-standard` to `verifier-standard`, so no published name reuses the ordinary-English
  adjective or the maintainer's former project name. The `vstd`, `verifier`, and
  `verifiable` command names all continue to work; `verifiable` is a command name only
  and no longer names an import package.
- Derive the release source-archive name from the manifest during verification, so
  manifests published through `v1.1.1` that bind `verifiable-standard-<release>.zip`
  remain verifiable without republishing.
- Record the import-package, distribution, and archive renames in
  `WIRE_IDENTIFIERS.md`. No receipt serialized receipt identifier, schema `$id`, or canonical digest
  changes.
- Attribute the specifications, distribution metadata, and governance decision rights to
  `TimeLordRaps`. The legal name remains the copyright holder in `NOTICE`.
- Add a normalized, byte-reproducible Python source distribution beside the reproducible
  wheel; verify their name, version, import package, and frozen console-script set before
  release.
- Publish only the tested wheel and source distribution through PyPI Trusted Publishing
  after explicit approval in the protected `pypi` environment. The GitHub release keeps
  the full source ZIP and external byte manifest as the public provenance coordinate.
- Document that the unrelated PyPI project named `verifier` shares the same import name
  and must not be co-installed; this is an ecosystem collision boundary, not a claim to
  that distribution coordinate.

- Rename the VSTD-2 section 7 lifecycle term `VERIFIABLE` to `GEOMETRY_INSPECTABLE`
  and record in `WIRE_IDENTIFIERS.md` that the section 7 vocabulary is prose-only, so
  no status token reuses the maintainer's name and no serialized receipt value changes.
- Label the reference emulator's synthetic accelerator descriptor `vendor` as
  `EMULATED` instead of the maintainer's name, so fabricated hardware evidence cannot
  read as maintainer attestation.
- Remove maintainer-scoped phrasing from normative specification prose: conformance is
  defined by the documents, and the independent auditor role is named by the standard
  rather than by the maintainer.

- Correct the SimulacraBench synthetic specimen additively: unobserved private
  artifacts now remain `IDENTIFIED`, and the public challenge stops at
  `CHALLENGED` without a maintainer-authored adjudication.
- Require content-bound observed bytes before deriving `AVAILABLE` or `PORTABLE`;
  locator and retention declarations alone no longer elevate availability.
- Expand the public presentation gate to reject drive-qualified paths, private
  locator schemes, deployment fields, local model artifact filenames, business
  operations identifiers, common secret shapes, and email addresses.

## 1.1.1 - 2026-08-22

- Replace the overview's generic maturity badges with the exact status of every
  object and Graph numbered profile, so the presentation cannot imply evidence or
  implementation maturity that the specifications do not establish.
- Enforce those visual labels in the presentation gate and publish canonical
  receipt schemas at their declared GitHub Pages `$id` routes.
- Add contributor guardrails for the live schema routes, the Python 3.10 floor,
  and the immediate-publication consequences of edits to Pages content.

## 1.1.0 - 2026-08-22

- Add `vstd demo`, a deterministic four-scenario adversarial demonstration that
  rejects a proof grounded to the wrong artifact, preserves a checked `UNKNOWN`,
  rejects verification-cost inflation, and exposes a revoked transitive ancestor.
- Publish the replayable demo specimens, a newcomer quickstart, a public technical
  roadmap, an ecosystem boundary map, and a focused project overview site.
- Make `vstd` the canonical cross-platform command while retaining `verifier` and
  `verifiable` as compatibility aliases. This avoids collision with Windows Driver
  Verifier without breaking previously issued command references.
- Replace the unused adopter-migration document name with an implementation
  compatibility note; no external adoption or adopter migration is implied.
- Add automated checks for documentation links, version agreement, public-boundary
  language, packaged demo behavior, and checked-in specimen determinism.
- Add repository-level instructions that keep automated contributors inside VSTD's
  fail-closed claim, dependency, compatibility, and public/private boundaries.

## 1.0.1 - 2026-08-22

- State explicitly that each VSTD closure coordinate requires its own evidence:
  Refutability does not supply, entail, upgrade, or repair prerequisite coordinates.
- Replace unsupported Tarski, generic NP-certificate, CNF-equals-3-SAT, and
  physical-world co-NP claims with bounded statements tied to implemented formal
  languages and declared observation surfaces.
- Replace adopter-migration framing with an exact current wire-dispatch registry; no
  external adoption is claimed.
- Generate source releases from exact public Git objects and publish a separate
  manifest binding the resolvable ref, commit, archive digest, file set, and member
  bytes. Line-ending equivalence is not accepted as byte identity.
- Add a side-effect-free manifest plan command and make unsandboxed execution visible
  at the CLI and README boundary without pretending declared-path checks sandbox the
  subprocess.
- Test the advertised Python 3.10 through 3.13 range, add release-integrity and
  installed-wheel jobs, and expose one required conformance gate for branch protection.
- Add an owner-dispatched release workflow for an existing tag that refuses a
  non-default-branch dispatch or a tag outside protected history, requires the protected
  conformance check and an owner-confirmed immutable-release preflight, rebuilds and
  smoke-tests exact artifacts, records tag signature status without relabeling it, and
  creates GitHub/Sigstore attestations for every uploaded asset.
- Add structured ambiguity, counterexample, and implementation feedback surfaces plus
  public conduct and pull-request consequence checks.

## 1.0.0 - 2026-08-22

- Redesign specification numbers as cumulative numbered profiles: VSTD-1 through
  VSTD-5 on the object axis and VSTD-GRAPH-1 through VSTD-GRAPH-5 on the
  collection axis.
- Establish integer numbered-profile specification paths while release history remains available in
  the corresponding Git tags.
- Add the fourteen-rung VSTD-4 structural calculation and compute its candidate depth by
  iterated satisfiability rather than copying a declared depth. Version 1.2.0 clarifies
  that its caller-supplied references do not establish VSTD-4 conformance.
- Add the `VSTD4-GDC-1` grounded decision-certificate format, independent bounded
  checker, Horn/unit-propagation tier, width-bounded and general-resolution tiers,
  and evidence-bearing `UNKNOWN` results on exhaustion.
- Add machine-readable refutation surfaces, precommitment envelopes, availability
  assessment, append-only challenge adjudication, monotonic degradation, and
  refutability closure.
- Preserve the historical `graph_level` compatibility calculation from membership, provenance closure,
  status, and caller-supplied edge ratings, with a certificate explaining the next
  unreachable candidate Graph profile. Version 1.2.0 labels conformance `NOT_ESTABLISHED`.
- Replace fabricated conflict evidence, literal trust-boundary claims, and
  decorative policy certificates with checked evidence and fail-closed divergence.
- Publish a draft VSTD-5 witness-corroboration interface. No independent witness
  implementation or interoperability claim is included.
- Move profile-specific documentation under `docs/` and publish schemas with stable
  compatibility filenames and paths.

## 0.2.0 - 2026-08-21

- Implement VSTD-3.0 Universal Accelerator Accountability without changing earlier
  receipt semantics.
- Add strict deterministic VSTD 3 types and JSON Schemas, plus a data-driven registry
  covering 37 accelerator/supporting-device profiles.
- Add the virtual firmware accountability state machine, nonce-bound test attestation,
  typed compute accounting, authenticated continuity, reset epochs, and local/file
  anchor interfaces.
- Add partition/topology and enrolled-fleet verification with physical/logical
  double-counting protection.
- Add generic, NVIDIA, AMD, Intel, and Google/AWS/Microsoft provider fixture boundaries.
  Opaque vendor evidence is preserved without invented verification.
- Compose device, firmware, execution, accounting, continuity, and provider evidence
  into the existing provenance hypergraph and blast-radius implementation.
- Add `hardware`, `continuity`, `fleet`, `evidence`, and `claims` CLI command families
  with JSON and explicit `PASS`/`FAIL`/`UNKNOWN`/`UNSUPPORTED` results.
- Add adversarial, epistemic, canonicalization, schema, provenance, adapter, CLI, and
  backward-compatibility tests.
- Publish a VSTD 3 threat model, vendor integration kit, migration guide, primary-source
  references, and claim-by-claim plain-language translations.

## 0.1.0 - 2026-08-21

- Publish the initial claim-mechanics, provenance-graph, and experimental
  verification-geometry surfaces.
- Publish zero-required-dependency receipt, provenance, geometry, and policy primitives.
- Publish an optional logits-level constraint kernel with atomic dependency profiles.
- Add a target-neutral public CLI for generic-run and stored VSTD-DATA receipts.
- Fail closed on malformed provenance graphs, inflated coverage metrics, dangling
  references, and omitted artifact status.
- Clarify that digest, license, and policy fields bind recorded declarations rather
  than proving real-world truth or complete lineage.
- Add a non-normative predictive-AI and competition-evaluation integration profile.
- Add a plain-language claim translation guide stating why each bounded claim can or
  cannot be made and what evidence it requires.
- Explicitly exclude private operational material and target-specific adapters.
- Release the specification, documentation, and reference implementation under the
  Apache License 2.0 with a repository `NOTICE` file.
