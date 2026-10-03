# Current-object meta-tier and certificate reference

> **Local draft:** derived from a selected release worktree. Do not publish
> until the source is committed and this page is regenerated and validated
> against that exact commit.

> **Acronyms and shorthand:** application programming interface (API);
> artificial intelligence (AI); central processing unit (CPU);
> graphics processing unit (GPU); identifier (ID);
> JavaScript Object Notation (JSON);
> National Institute of Standards and Technology (NIST);
> Secure Hash Algorithm 256-bit (SHA-256);
> Software Bill of Materials (SBOM);
> Supply Chain Integrity, Transparency, and Trust (SCITT);
> Supply-chain Levels for Software Artifacts (SLSA);
> Coordinated Universal Time (UTC);
> Unicode Transformation Format, 8-bit (UTF-8);
> Verifier Standard (VSTD). Uppercase object names are formal namespace
> identifiers; their meanings appear in the object sections below.

The Verifier Standard (VSTD) current-object namespace has 26 admitted object
kinds and nine meta-tiers, yielding 234 required object-tier **slots**.
These counts are dimensionless. Each slot is an applicability requirement,
not a certificate. An internal objective uses `<object>-<tier>.<m>`; `m`
is a one-based, dimensionless objective index, not an implemented-count or
assurance score. A certificate is a specific retained/replayable evidence
record for a selected objective, not the slot that contains it.

The current inventory identifies **3 replayable objective routes** and
**231 slots with UNKNOWN mechanism status**. One replayable objective does
not establish its whole tier, its object's other tiers, or polished status.
The current inventory emits a `.1` coordinate hint for every unknown slot;
that hint is **not** a registered inner objective or a certificate.
All 234 slots are required. Inapplicability needs independently admitted
evidence; a producer cannot waive a slot by declaration.

## The nine questions

| Tier | Name | Required question |
|---:|---|---|
| 1 | Facets | Which fundamental structural facets constitute this object? |
| 2 | Dynamics | Which transitions and interactions can its facets undergo? |
| 3 | Statics | Which external constraints and invariants must hold? |
| 4 | Closure | What exact evidence closes a bounded claim about it? |
| 5 | Independence | Which facets and categories must remain separate, and where does the proposition require a non-self-witnessing or independent check? |
| 6 | Privacy | What information may be observed or emitted, by whom, and under which bound? |
| 7 | Consent | Whose consent is required, to what action, in what scope and interval, and how is revocation checked? |
| 8 | Governance | Which applicable governance decisions, laws or rules, and ethical or moral boundaries constrain this object; who has authority to select them; and how are they enforced and contested? |
| 9 | Security | Against which explicitly bounded adversarial or failure conditions must this object's execution, evidence, information, availability or enforcement remain protected, and which trusted mechanism detects or refuses a violation? |

## Inspect the machine-readable inventory

From the matching candidate source checkout, run:

```sh
vstd current-object catalog --inventory --json
vstd polish catalog --inventory --json
```

The first command emits `verifier-current-object-inventory-1` with
`routes`, `inventory`, and `slot_count`. The second exposes the same
234-slot inventory beside the experimental polished-artifact gate.
Catalog exit 0 reports a readable inventory; it does not mean any
subject passed. The `polish` assessment cannot issue polished status
under its current contract. Current-object checking selects one native
objective with an external request and policy; no whole-object or
whole-tier conformance follows from a single replay.

## Coordinate and legacy boundary

The `src/verifier/standard/META_TIERS.md` (selected worktree source) defines the nine-tier questions. The `src/verifier/standard/NAMESPACE_OBJECTS.md` (selected worktree source) defines admitted kinds and typed composition. The `src/verifier/domains/inventory.py` (selected worktree source) records each slot's rationale and current replay route. The `src/verifier/standard/POLISHED_ARTIFACTS.md` (selected worktree source) keeps complete closure and issuance unestablished.

The `src/verifier/standard/DOMAIN_OBLIGATIONS.md` (selected worktree source)
contains 654 distinct numbered rows across its historical
tiers 1–6: tier 1 = 118, tier 2 = 111, tier 3 = 100, tier 4 = 100, tier 5 = 111, tier 6 = 114. These are **catalogued propositions**, not a count of current
registered certificates. Legacy tier 5 is domain adaptation, while current
tier 5 is independence. Legacy tier 6 is disclosure, only a partial
projection of current privacy. Identically spelled coordinates require
an explicit semantic-version selection before they can be compared.
Historical VSTD and Graph numbered-profile certificates remain under their
own catalogue and wire identifiers; this page does not upgrade their verdicts.

### Historical domain-obligation index

Counts below are **catalogued inner propositions**, not current-object
certificates. Follow each link for the exact historical proposition,
prerequisites, and source. A blank means the catalogue has no such section.

| Historical object | Tier 1 | Tier 2 | Tier 3 | Tier 4 | Tier 5 | Tier 6 | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| `DATA` | 6 | 6 | 6 | 6 | 6 | 6 | 36 |
| `ENV` | 6 | 6 | 5 | 5 | 6 | 6 | 34 |
| `BENCH` | 7 | 6 | 7 | 5 | 6 | 6 | 37 |
| `TRAIN` | 6 | 6 | 5 | 6 | 6 | 6 | 35 |
| `HYPER` | 6 | 6 | 5 | 5 | 5 | 6 | 33 |
| `MODEL` | 5 | 5 | 6 | 5 | 6 | 6 | 33 |
| `SIM` | 7 | 6 | 5 | 5 | 6 | 6 | 35 |
| `HARNESS` | 5 | 5 | 4 | 5 | 6 | 6 | 31 |
| `AGENT` | 7 | 5 | 3 | 4 | 5 | 6 | 30 |
| `BOT` | 5 | 5 | 4 | 4 | 6 | 6 | 30 |
| `OWNER` | 6 | 6 | 6 | 6 | 6 | 6 | 36 |
| `HUMAN` | 6 | 6 | 6 | 6 | 6 | 6 | 36 |
| `ROLE` | 6 | 6 | 6 | 5 | 6 | 6 | 35 |
| `COLLECTIVE` | 6 | 6 | 4 | 4 | 6 | 6 | 32 |
| `IDENTITY` | 6 | 7 | 6 | 7 | 7 | 6 | 39 |
| `ACTOR` | 7 | 7 | 6 | 6 | 6 | 6 | 38 |
| `TOKEN` | 14 | 14 | 14 | 14 | 14 | 6 | 76 |
| `VERIFIER` | 5 | 1 | 1 | 1 | 1 | 6 | 15 |
| `HARDWARE` | 2 | 2 | 1 | 1 | 1 | 6 | 13 |

## Current replayable inner objectives

### `OBJECT-1.1` — OBJECT tier 1

**Exact claim:** Generic canonical representation and address binding for admitted namespace object.

**Facet:** ObjectKind, object_id, payload, operands, canonical bytes.

**Translation:** NamespaceObject to canonical JSON bytes and SHA-256 digest.

**Mechanism:** `verifier.domains.contracts.object_facets.recheck_object_facets_certificate`

**Evidence format:** `verifier-current-object-facets-certificate-1`

**Admitted native results:** `PASS`, `FAIL`, `UNKNOWN`, `REJECTED`. A route being replayable does not mean a particular claim passes.

**Assumptions and exclusions:** Finite typed composition; does not authenticate human identity or physical existence.

**Invalidation:** Changes to object payload, kind, operands, or policy trust roots.

**Resource bounds:** `max_certificate_bytes=16777216` bytes, `max_selection_text_bytes=1048576` bytes.

**Reproduce:** `vstd current-object check <cert> --semantic-version verifier-current-object-obligations-1 --objective OBJECT-1.1 --represented-kind <kind> --request <req> --policy <pol>`

**Public route and test:** `tests/test_current_object_routes.py::test_public_cli_reads_local_files_and_leaves_them_unchanged`

### `HYPER-4.1` — HYPER tier 4

**Exact claim:** Finite declared HYPER operand cone closure and acyclic composition.

**Facet:** HYPER composite object and reachable operand dependency tree.

**Translation:** Namespace operand map and collection-wide references.

**Mechanism:** `verifier.domains.contracts.hyper_closure.recheck_hyper_closure_certificate`

**Evidence format:** `verifier-current-hyper-closure-certificate-1`

**Admitted native results:** `PASS`, `FAIL`, `UNKNOWN`, `REJECTED`. A route being replayable does not mean a particular claim passes.

**Assumptions and exclusions:** Declared collection records; does not prove semantic correctness of composite operands.

**Invalidation:** Missing operand in collection, cyclic reference, dangling ID.

**Resource bounds:** `max_certificate_bytes=16777216` bytes, `max_selection_text_bytes=1048576` bytes.

**Reproduce:** `vstd current-object check <cert> --semantic-version verifier-current-object-obligations-1 --objective HYPER-4.1 --represented-kind HYPER --request <req> --policy <pol>`

**Public route and test:** `tests/test_current_object_routes.py::test_hyper_operand_closure_route`

### `SIM-5.1` — SIM tier 5

**Exact claim:** Finite declared capability effect confinement and isolation of simulation states.

**Facet:** SIM object, virtual hardware, state partitions, transitions, effects.

**Translation:** State transition model and isolation evidence bytes.

**Mechanism:** `verifier.domains.contracts.object_grounding.recheck_current_object_certificate`

**Evidence format:** `verifier-current-object-certificate-1`

**Admitted native results:** `PASS`, `FAIL`, `UNKNOWN`, `REJECTED`. A route being replayable does not mean a particular claim passes.

**Assumptions and exclusions:** Declared state model and partition tags; does not prove kernel/OS-level process containment.

**Invalidation:** State partition violation, illegal capability access, missing transition.

**Resource bounds:** `max_certificate_bytes=16777216` bytes, `max_selection_text_bytes=1048576` bytes.

**Reproduce:** `vstd current-object check <cert> --semantic-version verifier-current-object-obligations-1 --objective SIM-5.1 --represented-kind SIM --request <req> --policy <pol>`

**Public route and test:** `tests/test_current_object_routes.py::test_replay_sim_isolation_escape_fails`

## Complete 234-slot requirement map

Every row below is REQUIRED. `UNKNOWN` means no registered replayable
objective for that slot in this inventory. No row claims a PASS for a
specific artifact. The short slot address omits the internal `.m` index
until an objective is actually registered.

### HUMAN

Living person and human accountability termination root.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `HUMAN-1` | Facets | Structural attributes, biological identifiers, and legal personality attributes constituting a living human. | UNKNOWN — no registered objective |
| `HUMAN-2` | Dynamics | Cognitive agency transitions, delegation grants, and authorization state changes performed by a human. | UNKNOWN — no registered objective |
| `HUMAN-3` | Statics | Non-delegable living personhood, biological mortality, and physical accountability grounding invariants. | UNKNOWN — no registered objective |
| `HUMAN-4` | Closure | Verification of authentic human attribution, non-repudiation evidence, and identity termination closure. | UNKNOWN — no registered objective |
| `HUMAN-5` | Independence | Separation of human principal from automated decision systems and non-self-witnessing verification. | UNKNOWN — no registered objective |
| `HUMAN-6` | Privacy | Protection of personal data, biometric identifiers, and private behavioral boundaries against disclosure. | UNKNOWN — no registered objective |
| `HUMAN-7` | Consent | Explicit, informed, uncoerced human consent, scope definition, interval validity, and revocation checking. | UNKNOWN — no registered objective |
| `HUMAN-8` | Governance | Applicable jurisdictional laws, human rights frameworks, fiduciary duties, and ethical governance constraints. | UNKNOWN — no registered objective |
| `HUMAN-9` | Security | Mitigations against physical coercion, credential theft, biometric spoofing, and social engineering attacks. | UNKNOWN — no registered objective |

### ACTOR

Accountable decision maker (HUMAN, AGENT, BOT) rooted in a responsible HUMAN.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `ACTOR-1` | Facets | Decision-maker classification (HUMAN, AGENT, BOT) and human-rooted responsibility attribution structures. | UNKNOWN — no registered objective |
| `ACTOR-2` | Dynamics | Decision dispatch, action execution, delegation chains, and accountability flow across systems. | UNKNOWN — no registered objective |
| `ACTOR-3` | Statics | Strict non-circularity of delegation chains and mandatory responsible human root invariants. | UNKNOWN — no registered objective |
| `ACTOR-4` | Closure | Complete attribution closure, verifiable decision trace, and human responsibility lineage evidence. | UNKNOWN — no registered objective |
| `ACTOR-5` | Independence | Separation of decision execution from auditing and logging witnesses to prevent self-witnessing. | UNKNOWN — no registered objective |
| `ACTOR-6` | Privacy | Zero-knowledge presentation of actor qualifications and masking of actor metadata where authorized. | UNKNOWN — no registered objective |
| `ACTOR-7` | Consent | Consent scopes for delegated actor decision-making, duration bounds, and revocability enforcement. | UNKNOWN — no registered objective |
| `ACTOR-8` | Governance | Organizational policies, corporate governance bylaws, and legal responsibility attribution rules. | UNKNOWN — no registered objective |
| `ACTOR-9` | Security | Protection against unauthorized delegation, session hijacking, compromised keys, and rogue decision loops. | UNKNOWN — no registered objective |

### COLLECTIVE

Organized group, graph of roles and member relations.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `COLLECTIVE-1` | Facets | Organized group composition, role membership graph, governance charter, and quorum rules. | UNKNOWN — no registered objective |
| `COLLECTIVE-2` | Dynamics | Member admission, departure, voting rounds, consensus formation, and charter amendments. | UNKNOWN — no registered objective |
| `COLLECTIVE-3` | Statics | Quorum thresholds, non-empty charter invariants, and member non-duplication invariants. | UNKNOWN — no registered objective |
| `COLLECTIVE-4` | Closure | Ratified consensus closure, complete voting receipts, and recorded minute proofs. | UNKNOWN — no registered objective |
| `COLLECTIVE-5` | Independence | Independence of voting members, Sybil resistance, and absence of single-point coercion. | UNKNOWN — no registered objective |
| `COLLECTIVE-6` | Privacy | Secret ballot protections, blinded membership rosters, and confidential deliberation bounds. | UNKNOWN — no registered objective |
| `COLLECTIVE-7` | Consent | Collective consent ratification, supermajority approval rules, and member opt-in/opt-out terms. | UNKNOWN — no registered objective |
| `COLLECTIVE-8` | Governance | Distributed Aggregated Governance, bylaws, legal entity governance, and dispute resolution rules. | UNKNOWN — no registered objective |
| `COLLECTIVE-9` | Security | Protection against 51% attacks, bribery, collusion, censorship, and voter impersonation. | UNKNOWN — no registered objective |

### ROLE

Authority-bearing role class and occupancy boundary.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `ROLE-1` | Facets | Authority class specification, permissible action sets, privilege bounds, and occupancy requirements. | UNKNOWN — no registered objective |
| `ROLE-2` | Dynamics | Role activation, suspension, privilege delegation, scope expansion, and de-provisioning. | UNKNOWN — no registered objective |
| `ROLE-3` | Statics | Separation-of-duties invariants, mutually exclusive role constraints, and least-privilege bounds. | UNKNOWN — no registered objective |
| `ROLE-4` | Closure | Complete authorization matrix closure and non-vacant operational occupancy proof. | UNKNOWN — no registered objective |
| `ROLE-5` | Independence | Separation of conflicting authority classes and independent role-granting authorization. | UNKNOWN — no registered objective |
| `ROLE-6` | Privacy | Concealment of internal authority mappings and selective disclosure of role privileges. | UNKNOWN — no registered objective |
| `ROLE-7` | Consent | Role assumption consent, duty acceptance agreement, and voluntary resignation rights. | UNKNOWN — no registered objective |
| `ROLE-8` | Governance | Institutional policies governing role assignment, authority hierarchy, and statutory requirements. | UNKNOWN — no registered objective |
| `ROLE-9` | Security | Mitigations against privilege escalation, unauthorized role assumption, and credential forging. | UNKNOWN — no registered objective |

### IDENTITY

Binding of a bearer ACTOR into an admitted ROLE class.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `IDENTITY-1` | Facets | Association binding between a bearer ACTOR, an admitted ROLE, and cryptographic credentials. | UNKNOWN — no registered objective |
| `IDENTITY-2` | Dynamics | Identity issuance, credential rotation, renewal, suspension, and identity revocation. | UNKNOWN — no registered objective |
| `IDENTITY-3` | Statics | Cryptographic binding invariants, credential format validity, and single-active-binding rules. | UNKNOWN — no registered objective |
| `IDENTITY-4` | Closure | Closed credential chain verification, non-revocation proofs, and root trust validation. | UNKNOWN — no registered objective |
| `IDENTITY-5` | Independence | Separation of identity issuer, credential bearer, and relying party verifier. | UNKNOWN — no registered objective |
| `IDENTITY-6` | Privacy | Pseudonymous identifiers, unlinkable credentials, and zero-knowledge attribute presentation. | UNKNOWN — no registered objective |
| `IDENTITY-7` | Consent | Subject consent for identity verification, claims presentation, and attribute sharing. | UNKNOWN — no registered objective |
| `IDENTITY-8` | Governance | Trust framework compliance, identity assurance standards, and public-key infrastructure policies. | UNKNOWN — no registered objective |
| `IDENTITY-9` | Security | Resistance against identity impersonation, credential theft, replay attacks, and key compromise. | UNKNOWN — no registered objective |

### OWNER

Ownership relation linking an ACTOR to held OBJECTs and rights.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `OWNER-1` | Facets | Property relation linking an ACTOR to held OBJECTs, rights bundles, and legal instruments. | UNKNOWN — no registered objective |
| `OWNER-2` | Dynamics | Transfer of ownership, rights licensing, encumbrance assignment, and abandonment. | UNKNOWN — no registered objective |
| `OWNER-3` | Statics | Conservation of ownership title, no double-ownership without joint tenure, and eligibility invariants. | UNKNOWN — no registered objective |
| `OWNER-4` | Closure | Clear title chain closure, transfer receipt verification, and absence of outstanding liens. | UNKNOWN — no registered objective |
| `OWNER-5` | Independence | Independence of ownership registrar and transfer witness from owner and transferee. | UNKNOWN — no registered objective |
| `OWNER-6` | Privacy | Confidential ownership registries, blinded holdings balances, and private title transfers. | UNKNOWN — no registered objective |
| `OWNER-7` | Consent | Explicit owner transfer consent, asset usage permission grant, and revocable license terms. | UNKNOWN — no registered objective |
| `OWNER-8` | Governance | Property law compliance, statutory forfeiture rules, and legal dispute adjudication protocols. | UNKNOWN — no registered objective |
| `OWNER-9` | Security | Mitigations against asset theft, double-transfer fraud, unauthorized encumbrance, and signature forgery. | UNKNOWN — no registered objective |

### HARDWARE

Execution substrate, platform architecture, and devices.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `HARDWARE-1` | Facets | Substrate architecture, CPU/GPU compute units, volatile/persistent memory, and peripheral buses. | UNKNOWN — no registered objective |
| `HARDWARE-2` | Dynamics | Execution cycles, power state transitions, clock frequency adjustments, and thermal state changes. | UNKNOWN — no registered objective |
| `HARDWARE-3` | Statics | Physical silicon bounds, measured boot constants, fuse configurations, and hardware serial numbers. | UNKNOWN — no registered objective |
| `HARDWARE-4` | Closure | Complete measured boot attestation closure and hardware security module verification. | UNKNOWN — no registered objective |
| `HARDWARE-5` | Independence | Hardware root of trust independence from executed software and out-of-band verifier channels. | UNKNOWN — no registered objective |
| `HARDWARE-6` | Privacy | Side-channel emissions limits, memory bus encryption, and secure enclave isolation boundaries. | UNKNOWN — no registered objective |
| `HARDWARE-7` | Consent | Operator consent for remote hardware lease, execution provisioning, and diagnostic telemetry. | UNKNOWN — no registered objective |
| `HARDWARE-8` | Governance | Hardware export regulations, regulatory emission certifications, and environmental compliance. | UNKNOWN — no registered objective |
| `HARDWARE-9` | Security | Protection against physical tampering, fault injection, Spectre/Meltdown side channels, and supply chain interdiction. | UNKNOWN — no registered objective |

### RECEIPT

Portable bounded refutable evidence record linking subject and execution.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `RECEIPT-1` | Facets | Evidence record structure, subject reference, hardware execution linkage, and claim coordinates. | UNKNOWN — no registered objective |
| `RECEIPT-2` | Dynamics | Receipt generation, validation replay, revocation event logging, and ledger registration. | UNKNOWN — no registered objective |
| `RECEIPT-3` | Statics | Canonical serialization byte invariants, immutable SHA-256 digest bindings, and schema validity. | UNKNOWN — no registered objective |
| `RECEIPT-4` | Closure | Refutable transformation closure, prerequisite receipt chain validation, and complete proof bounds. | UNKNOWN — no registered objective |
| `RECEIPT-5` | Independence | Independent notary corroboration, transparency log inclusion, and SCITT witness checks. | UNKNOWN — no registered objective |
| `RECEIPT-6` | Privacy | Selective redaction of confidential evidence fields while preserving cryptographic verification. | UNKNOWN — no registered objective |
| `RECEIPT-7` | Consent | Declarant consent to evidence publication and consumer acceptance of receipt boundaries. | UNKNOWN — no registered objective |
| `RECEIPT-8` | Governance | Audit standard compliance, evidence retention mandates, and regulatory evidence admissibility. | UNKNOWN — no registered objective |
| `RECEIPT-9` | Security | Tamper-evident hash chaining, digital signature non-repudiation, and digest collision resistance. | UNKNOWN — no registered objective |

### OBJECT

Foundational generic admitted computational or relational entity.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `OBJECT-1` | Facets | Canonical JSON representation, object_id, ObjectKind, payload dictionary, and operand references. | `OBJECT-1.1` — REPLAYABLE (see above) |
| `OBJECT-2` | Dynamics | Representation serialization, versioned lineage progression, and referenced operand binding. | UNKNOWN — no registered objective |
| `OBJECT-3` | Statics | Canonical UTF-8 byte serialization, SHA-256 digest uniqueness, and finite structural invariants. | UNKNOWN — no registered objective |
| `OBJECT-4` | Closure | Canonical representation and address closure under admitted VSTD-NAMESPACE. | UNKNOWN — no registered objective |
| `OBJECT-5` | Independence | Separation of object identity from reference pointers and independent address reproduction. | UNKNOWN — no registered objective |
| `OBJECT-6` | Privacy | Minimal disclosure of payload attributes and confidential property masking. | UNKNOWN — no registered objective |
| `OBJECT-7` | Consent | Data subject consent for object inclusion, transformation, and distribution. | UNKNOWN — no registered objective |
| `OBJECT-8` | Governance | Namespace admission governance, schema authority rules, and taxonomy maintenance. | UNKNOWN — no registered objective |
| `OBJECT-9` | Security | Prevention of canonical byte tampering, injection vulnerabilities, and payload forgery. | UNKNOWN — no registered objective |

### GRAPH

Collection of artifacts, vertices, edges, and lineage relations.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `GRAPH-1` | Facets | Node inventories, directed edge sets, edge relation typings, and collection boundaries. | UNKNOWN — no registered objective |
| `GRAPH-2` | Dynamics | Node addition, edge insertion, subgraph extraction, topological traversal, and mutation logging. | UNKNOWN — no registered objective |
| `GRAPH-3` | Statics | Directed acyclic graph invariants, connectivity constraints, and unique node identifier rules. | UNKNOWN — no registered objective |
| `GRAPH-4` | Closure | Complete reachability closure, transitive edge traversal proofs, and boundary integrity. | UNKNOWN — no registered objective |
| `GRAPH-5` | Independence | Independent graph notary validation and cross-repository edge corroboration. | UNKNOWN — no registered objective |
| `GRAPH-6` | Privacy | Graph topology anonymization, edge sanitization, and k-anonymity over relationship graphs. | UNKNOWN — no registered objective |
| `GRAPH-7` | Consent | Participant consent for relationship linking, graph publishing, and node inclusion. | UNKNOWN — no registered objective |
| `GRAPH-8` | Governance | Graph schema standards, federation policies, and cross-organization lineage governance. | UNKNOWN — no registered objective |
| `GRAPH-9` | Security | Mitigations against edge injection attacks, graph poisoning, cyclic denial-of-service, and false lineage claims. | UNKNOWN — no registered objective |

### SPACE

Spatial execution, network coordinate, or storage domain.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `SPACE-1` | Facets | Spatial coordinate systems, network namespaces, memory address ranges, and storage partitions. | UNKNOWN — no registered objective |
| `SPACE-2` | Dynamics | Coordinate remapping, routing table updates, memory allocation/deallocation, and spatial migration. | UNKNOWN — no registered objective |
| `SPACE-3` | Statics | Spatial coordinate non-overlap invariants, memory alignment bounds, and partition isolation bounds. | UNKNOWN — no registered objective |
| `SPACE-4` | Closure | Spatial boundary containment closure and complete non-leakage verification. | UNKNOWN — no registered objective |
| `SPACE-5` | Independence | Spatial isolation verification and physical/virtual channel non-interference proofs. | UNKNOWN — no registered objective |
| `SPACE-6` | Privacy | Network address obfuscation, geolocation privacy, and physical address protection. | UNKNOWN — no registered objective |
| `SPACE-7` | Consent | Consent for spatial tracking, geolocation monitoring, and memory space inspection. | UNKNOWN — no registered objective |
| `SPACE-8` | Governance | Jurisdictional territorial governance, frequency band regulations, and storage sovereignty rules. | UNKNOWN — no registered objective |
| `SPACE-9` | Security | Memory safety mitigations (ASLR, DEP), network intrusion defense, and spatial breakout prevention. | UNKNOWN — no registered objective |

### TIME

Temporal interval, sequence, clock source, or epoch coordinate.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `TIME-1` | Facets | Time coordinates, timestamp formats, interval specifications, and clock reference metadata. | UNKNOWN — no registered objective |
| `TIME-2` | Dynamics | Clock ticks, temporal progression, interval expiration, timeout triggering, and epoch transitions. | UNKNOWN — no registered objective |
| `TIME-3` | Statics | Strict temporal monotonicity, causal arrow preservation, and physical clock skew bounds. | UNKNOWN — no registered objective |
| `TIME-4` | Closure | Closed interval bounds, synchronized timestamp proofs, and causal sequence verification. | UNKNOWN — no registered objective |
| `TIME-5` | Independence | Multi-source clock corroboration and independent time server consensus. | UNKNOWN — no registered objective |
| `TIME-6` | Privacy | Timestamp coarsening and differential privacy noise applied to temporal logs. | UNKNOWN — no registered objective |
| `TIME-7` | Consent | Consent duration validity windows, temporal authorization limits, and expiration enforcement. | UNKNOWN — no registered objective |
| `TIME-8` | Governance | UTC standardization compliance, statutory timestamping standards, and leap second handling. | UNKNOWN — no registered objective |
| `TIME-9` | Security | Protection against clock skew attacks, time replay attacks, timestamp manipulation, and NTP poisoning. | UNKNOWN — no registered objective |

### EVENT

Spatiotemporal occurrence binding TIME, SPACE, action, and payload.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `EVENT-1` | Facets | Spatiotemporal occurrence binding TIME, SPACE, acting entities, and action payload. | UNKNOWN — no registered objective |
| `EVENT-2` | Dynamics | Event emission, bus routing, handler dispatch, state mutation, and acknowledgment. | UNKNOWN — no registered objective |
| `EVENT-3` | Statics | Immutable historical occurrence invariant, causal prerequisite satisfaction, and payload integrity. | UNKNOWN — no registered objective |
| `EVENT-4` | Closure | Complete event log closure, sequence gap absence, and verified causality chains. | UNKNOWN — no registered objective |
| `EVENT-5` | Independence | Independent event witnessing and third-party append-only audit trail logging. | UNKNOWN — no registered objective |
| `EVENT-6` | Privacy | Payload attribute redaction, confidential event logging, and encrypted transit bounds. | UNKNOWN — no registered objective |
| `EVENT-7` | Consent | Subject consent for event capture, activity monitoring, and event log distribution. | UNKNOWN — no registered objective |
| `EVENT-8` | Governance | Audit trail compliance mandates, legal event retention schedules, and evidence admissibility. | UNKNOWN — no registered objective |
| `EVENT-9` | Security | Mitigations against event spoofing, event replay, log truncation, and unauthorized message injection. | UNKNOWN — no registered objective |

### ENV

Verifiable execution environment, dependencies, toolchain, and variables.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `ENV-1` | Facets | Environment variable definitions, toolchain versions, operating system configuration, and library dependencies. | UNKNOWN — no registered objective |
| `ENV-2` | Dynamics | Container provisioning, environment variable setting, process initialization, and teardown. | UNKNOWN — no registered objective |
| `ENV-3` | Statics | Pinned dependency digests, deterministic toolchain hashes, and immutable container image layers. | UNKNOWN — no registered objective |
| `ENV-4` | Closure | Hermetic environment closure, complete software bill of materials (SBOM), and dependency resolution proofs. | UNKNOWN — no registered objective |
| `ENV-5` | Independence | Clean-room execution isolation and decoupling from host environment state. | UNKNOWN — no registered objective |
| `ENV-6` | Privacy | Environment secret scrubbing, credential exclusion, and sanitized environment exports. | UNKNOWN — no registered objective |
| `ENV-7` | Consent | Administrator consent for environment instrumentation, inspection, and software installation. | UNKNOWN — no registered objective |
| `ENV-8` | Governance | Software supply chain security standards (SLSA, NIST), and organizational configuration baselines. | UNKNOWN — no registered objective |
| `ENV-9` | Security | Protection against malicious dependency injection, container breakout, and environment tampering. | UNKNOWN — no registered objective |

### DATA

Dataset integrity, content bytes, partition, schema, and immutability.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `DATA-1` | Facets | Raw payload bytes, schema specifications, row/column layouts, partition bounds, and metadata. | UNKNOWN — no registered objective |
| `DATA-2` | Dynamics | Data ingestion, append operations, schema transformations, and pipeline processing. | UNKNOWN — no registered objective |
| `DATA-3` | Statics | Content hash integrity, schema validity invariants, and snapshot immutability. | UNKNOWN — no registered objective |
| `DATA-4` | Closure | Lineage graph closure, provenance trace verification, and complete origin-to-current proof. | UNKNOWN — no registered objective |
| `DATA-5` | Independence | Independent data validation and segregation of training, validation, and test datasets. | UNKNOWN — no registered objective |
| `DATA-6` | Privacy | Differential privacy bounds, anonymization, pseudonymization, and sensitive field masking. | UNKNOWN — no registered objective |
| `DATA-7` | Consent | Data subject consent, purpose limitation compliance, and right-to-be-forgotten deletion workflows. | UNKNOWN — no registered objective |
| `DATA-8` | Governance | Data protection regulations (GDPR, CCPA, HIPAA), and data stewardship policies. | UNKNOWN — no registered objective |
| `DATA-9` | Security | Mitigations against data poisoning, tampering, unauthorized exfiltration, and bitrot corruption. | UNKNOWN — no registered objective |

### VERIFIER

Independent checking program, mechanism identity, and execution rules.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `VERIFIER-1` | Facets | Verification rule definitions, checking algorithm code, trusted computing base, and execution contract. | UNKNOWN — no registered objective |
| `VERIFIER-2` | Dynamics | Proof verification execution, constraint satisfaction cycles, and verdict emission. | UNKNOWN — no registered objective |
| `VERIFIER-3` | Statics | Verifier determinism, termination guarantees, and algorithmic soundness invariants. | UNKNOWN — no registered objective |
| `VERIFIER-4` | Closure | Formal proof closure, exhaustive rule evaluation, and zero unresolved proof obligations. | UNKNOWN — no registered objective |
| `VERIFIER-5` | Independence | Independence of verifier implementation from proof producer to avoid shared bugs. | UNKNOWN — no registered objective |
| `VERIFIER-6` | Privacy | Zero-knowledge claim verification without leaking confidential witness or proof inputs. | UNKNOWN — no registered objective |
| `VERIFIER-7` | Consent | Mutual consent on verification protocols, proof standards, and inspection permissions. | UNKNOWN — no registered objective |
| `VERIFIER-8` | Governance | Verifier accreditation standards, peer review, and formal specification governance. | UNKNOWN — no registered objective |
| `VERIFIER-9` | Security | Protection against verifier exploit payloads, memory corruption, soundness attacks, and resource exhaustion. | UNKNOWN — no registered objective |

### BENCH

Evaluation benchmark binding VERIFIER and DATA for scoring.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `BENCH-1` | Facets | Problem set specifications, evaluation tasks, scoring functions, and reference oracle bindings. | UNKNOWN — no registered objective |
| `BENCH-2` | Dynamics | Candidate attempt execution, score computation, adaptive query sequencing, and metric aggregation. | UNKNOWN — no registered objective |
| `BENCH-3` | Statics | Fixed test problem splits, invariant oracle answers, and deterministic scoring metrics. | UNKNOWN — no registered objective |
| `BENCH-4` | Closure | Evaluation closure across the complete problem set with no missing or substituted runs. | UNKNOWN — no registered objective |
| `BENCH-5` | Independence | Separation of benchmark evaluation set from model training data to detect contamination. | UNKNOWN — no registered objective |
| `BENCH-6` | Privacy | Confidential benchmark test questions and blinded evaluation queries to prevent overfitting. | UNKNOWN — no registered objective |
| `BENCH-7` | Consent | Model owner consent for benchmark evaluation, leaderboard listing, and score publication. | UNKNOWN — no registered objective |
| `BENCH-8` | Governance | Standardized benchmark committee rules, transparent metric definitions, and dispute protocols. | UNKNOWN — no registered objective |
| `BENCH-9` | Security | Mitigations against benchmark gaming, prompt injection attacks, test set exfiltration, and answer leakages. | UNKNOWN — no registered objective |

### ARCH

Computational model architecture, layer graph, and tensor shapes.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `ARCH-1` | Facets | Layer graph topology, operator specifications, tensor shapes, and activation definitions. | UNKNOWN — no registered objective |
| `ARCH-2` | Dynamics | Forward graph compilation, layer fusion, dynamic routing, and execution scheduling. | UNKNOWN — no registered objective |
| `ARCH-3` | Statics | Tensor dimension compatibility, acyclic computation flow, and invariant layer dimensions. | UNKNOWN — no registered objective |
| `ARCH-4` | Closure | Complete architecture definition closure with all submodules and operators resolved. | UNKNOWN — no registered objective |
| `ARCH-5` | Independence | Framework-independent architecture representation decoupled from proprietary runtimes. | UNKNOWN — no registered objective |
| `ARCH-6` | Privacy | Architecture IP protection, confidential layer topology, and obfuscated operator graph. | UNKNOWN — no registered objective |
| `ARCH-7` | Consent | Architecture licensing terms, open-source patent covenants, and derivative work consent. | UNKNOWN — no registered objective |
| `ARCH-8` | Governance | Open neural network exchange standards, model architecture registries, and safety guidelines. | UNKNOWN — no registered objective |
| `ARCH-9` | Security | Detection of architectural backdoors, Trojan trigger circuits, and malformed operator exploits. | UNKNOWN — no registered objective |

### TRAIN

Training run combining DATA, EVENT, BENCH, ARCH, and optimization.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `TRAIN-1` | Facets | Training recipe, hyperparameter configuration, optimizer specifications, loss functions, and dataset bindings. | UNKNOWN — no registered objective |
| `TRAIN-2` | Dynamics | Gradient computation, weight update steps, learning rate schedules, and checkpoint saves. | UNKNOWN — no registered objective |
| `TRAIN-3` | Statics | Deterministic seed initialization, reproducible batching, and invariant loss definitions. | UNKNOWN — no registered objective |
| `TRAIN-4` | Closure | Complete training run closure, verified step count, and rehashed checkpoint inventories. | UNKNOWN — no registered objective |
| `TRAIN-5` | Independence | Independent training run reproduction and non-colluding compute provider audits. | UNKNOWN — no registered objective |
| `TRAIN-6` | Privacy | Differential privacy in training (DP-SGD), secure aggregation, and training data privacy. | UNKNOWN — no registered objective |
| `TRAIN-7` | Consent | Data copyright owner consent for training ingestion and intellectual property licensing. | UNKNOWN — no registered objective |
| `TRAIN-8` | Governance | AI training transparency regulations, environmental compute reporting, and safety mandates. | UNKNOWN — no registered objective |
| `TRAIN-9` | Security | Mitigations against training data poisoning, Byzantine worker nodes, and gradient leakage. | UNKNOWN — no registered objective |

### HYPER

Composite entity with directed operand dependencies and cone closure.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `HYPER-1` | Facets | Composite structure, constituent operand roles, sub-object pointers, and assembly configuration. | UNKNOWN — no registered objective |
| `HYPER-2` | Dynamics | Operand resolution, sub-object dynamic binding, composition evaluation, and lifecycle cascade. | UNKNOWN — no registered objective |
| `HYPER-3` | Statics | Operand cone acyclicity, well-founded dependency hierarchy, and sub-object type compatibility. | UNKNOWN — no registered objective |
| `HYPER-4` | Closure | Finite declared HYPER operand cone closure and complete dependency tree admission. | `HYPER-4.1` — REPLAYABLE (see above) |
| `HYPER-5` | Independence | Decoupling of composite hyper-structure from operand implementation details. | UNKNOWN — no registered objective |
| `HYPER-6` | Privacy | Confidential sub-component masking and selective disclosure of composite operands. | UNKNOWN — no registered objective |
| `HYPER-7` | Consent | Composite author and constituent sub-object owners' mutual integration consent. | UNKNOWN — no registered objective |
| `HYPER-8` | Governance | Package composition policies, upstream dependency licensing, and component governance. | UNKNOWN — no registered objective |
| `HYPER-9` | Security | Mitigations against cyclic dependency denial-of-service, operand confusion, and dependency hijacking. | UNKNOWN — no registered objective |

### MODEL

Trained parameter weights, forward execution, and evaluation probes.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `MODEL-1` | Facets | Model weights tensors, quantization format, inference entry points, and tokenizer metadata. | UNKNOWN — no registered objective |
| `MODEL-2` | Dynamics | Forward inference passes, attention computation, token generation, and output sampling. | UNKNOWN — no registered objective |
| `MODEL-3` | Statics | Parameter tensor SHA-256 digests, numerical precision constraints, and immutable weight bytes. | UNKNOWN — no registered objective |
| `MODEL-4` | Closure | Inference metric recomputation closure and evaluation probe inventory verification. | UNKNOWN — no registered objective |
| `MODEL-5` | Independence | Third-party model evaluation on independent test sets without developer intervention. | UNKNOWN — no registered objective |
| `MODEL-6` | Privacy | Mitigations against weight inversion, training data extraction, and membership inference. | UNKNOWN — no registered objective |
| `MODEL-7` | Consent | Model deployment terms of service, end-user license agreements, and output usage consent. | UNKNOWN — no registered objective |
| `MODEL-8` | Governance | Responsible AI release governance, safety evaluations, and regulatory risk categorizations. | UNKNOWN — no registered objective |
| `MODEL-9` | Security | Hardening against adversarial perturbation, jailbreaking, prompt injection, and weight tampering. | UNKNOWN — no registered objective |

### HARNESS

Execution scaffold, test harness wrapper, and instrumentation.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `HARNESS-1` | Facets | Execution scaffold, test fixture setup, interception hooks, and measurement assertions. | UNKNOWN — no registered objective |
| `HARNESS-2` | Dynamics | Test case execution, observation capture, exception handling, and teardown execution. | UNKNOWN — no registered objective |
| `HARNESS-3` | Statics | Harness isolation invariants, deterministic interceptor behavior, and immutable test logic. | UNKNOWN — no registered objective |
| `HARNESS-4` | Closure | Exhaustive test suite execution closure with all assertions evaluated and recorded. | UNKNOWN — no registered objective |
| `HARNESS-5` | Independence | Separation of test harness logic from the target artifact under evaluation. | UNKNOWN — no registered objective |
| `HARNESS-6` | Privacy | Sanitization of sensitive test inputs and masking of proprietary traces in test reports. | UNKNOWN — no registered objective |
| `HARNESS-7` | Consent | Authorized testing agreement and scope consent for testing against target systems. | UNKNOWN — no registered objective |
| `HARNESS-8` | Governance | Quality assurance testing standards, safety verification policies, and compliance testing rules. | UNKNOWN — no registered objective |
| `HARNESS-9` | Security | Protection against harness escape, assertion mocking attacks, and test bypass exploits. | UNKNOWN — no registered objective |

### AGENT

Autonomous software execution entity with goals, memory, and tools.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `AGENT-1` | Facets | Agent goal representation, tool inventory, memory buffers, and action planning structures. | UNKNOWN — no registered objective |
| `AGENT-2` | Dynamics | Perception-planning-action loops, tool invocation, memory updates, and goal completion. | UNKNOWN — no registered objective |
| `AGENT-3` | Statics | Bounded memory consumption, immutable safety guardrails, and non-escalation invariants. | UNKNOWN — no registered objective |
| `AGENT-4` | Closure | Closed execution trajectory log, complete tool call verification, and goal termination proof. | UNKNOWN — no registered objective |
| `AGENT-5` | Independence | Multi-agent check-and-balance, independent supervisor monitoring, and external verification. | UNKNOWN — no registered objective |
| `AGENT-6` | Privacy | Private deliberation traces, confidential user interactions, and masked internal memory. | UNKNOWN — no registered objective |
| `AGENT-7` | Consent | User authorization for autonomous agent actions and human-in-the-loop confirmation gates. | UNKNOWN — no registered objective |
| `AGENT-8` | Governance | Autonomous systems safety governance, ethical alignment policies, and agent accountability standards. | UNKNOWN — no registered objective |
| `AGENT-9` | Security | Mitigations against prompt injection, unauthorized tool execution, memory corruption, and goal hijacking. | UNKNOWN — no registered objective |

### SIM

Generative simulation environment with state partitions and virtual hardware.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `SIM-1` | Facets | Simulation state spaces, state partition tags, virtual hardware devices, and transition tables. | UNKNOWN — no registered objective |
| `SIM-2` | Dynamics | Simulation ticks, state transitions, action effects on virtual hardware, and observation output. | UNKNOWN — no registered objective |
| `SIM-3` | Statics | Total state partition conservation and strict virtual hardware boundary invariants. | UNKNOWN — no registered objective |
| `SIM-4` | Closure | Complete simulation trace verification with every transition validated against declared rules. | UNKNOWN — no registered objective |
| `SIM-5` | Independence | Finite declared capability effect confinement and isolation of simulation states. | `SIM-5.1` — REPLAYABLE (see above) |
| `SIM-6` | Privacy | Simulation state privacy, player data confidentiality, and hidden-information game boundaries. | UNKNOWN — no registered objective |
| `SIM-7` | Consent | Participant consent for virtual world simulation, avatar interaction, and data logging. | UNKNOWN — no registered objective |
| `SIM-8` | Governance | Virtual environment rules, content standards, and simulation platform policies. | UNKNOWN — no registered objective |
| `SIM-9` | Security | Hypervisor and state escape prevention, resource starvation mitigation, and deterministic sandbox confinement. | UNKNOWN — no registered objective |

### BOT

Automated task executor confined within isolated SIM or designated envelope.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `BOT-1` | Facets | Automated task script, execution profile, virtual hardware confinement, and trigger schedule. | UNKNOWN — no registered objective |
| `BOT-2` | Dynamics | Task execution, API polling, scheduled command dispatch, and error handling loops. | UNKNOWN — no registered objective |
| `BOT-3` | Statics | Execution quota limits, strict capability whitelists, and bounded operation budgets. | UNKNOWN — no registered objective |
| `BOT-4` | Closure | Verified task completion receipt, execution log closure, and resource accounting proof. | UNKNOWN — no registered objective |
| `BOT-5` | Independence | Bot execution sandboxing and complete isolation from host operating system processes. | UNKNOWN — no registered objective |
| `BOT-6` | Privacy | Task parameter encryption, output masking, and confidential credential storage. | UNKNOWN — no registered objective |
| `BOT-7` | Consent | Explicit operator consent for bot automation tasks and rate-limited delegation permissions. | UNKNOWN — no registered objective |
| `BOT-8` | Governance | Automated bot identification disclosure regulations and API terms of service compliance. | UNKNOWN — no registered objective |
| `BOT-9` | Security | Botnet compromise defense, credential theft prevention, and unauthorized API invocation blocking. | UNKNOWN — no registered objective |

### TOKEN

Cryptographic or computational token representing access, unit, or marker.

| Slot | Tier | Required rationale | Current route |
|---|---|---|---|
| `TOKEN-1` | Facets | Token identifier, token type, denomination, issuance record, and owner attribution. | UNKNOWN — no registered objective |
| `TOKEN-2` | Dynamics | Token transfer, balance deduction/credit, minting, burning, and allowance approval. | UNKNOWN — no registered objective |
| `TOKEN-3` | Statics | Conservation of total supply, non-counterfeiting invariants, and balance non-negativity. | UNKNOWN — no registered objective |
| `TOKEN-4` | Closure | Complete transaction history closure and verifiable double-spending exclusion. | UNKNOWN — no registered objective |
| `TOKEN-5` | Independence | Independent settlement verifier consensus and non-custodial cryptographic verification. | UNKNOWN — no registered objective |
| `TOKEN-6` | Privacy | Zero-knowledge transaction amounts, stealth destination addresses, and transaction unlinkability. | UNKNOWN — no registered objective |
| `TOKEN-7` | Consent | Owner cryptographic signature authorization for transfer and allowance approval consent. | UNKNOWN — no registered objective |
| `TOKEN-8` | Governance | Monetary/economic policies, smart contract rule enforcement, and regulatory compliance. | UNKNOWN — no registered objective |
| `TOKEN-9` | Security | Reentrancy attack defenses, arithmetic overflow protections, and front-running mitigations. | UNKNOWN — no registered objective |

