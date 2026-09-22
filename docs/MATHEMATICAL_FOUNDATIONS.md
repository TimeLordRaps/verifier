# Mathematical foundations and interoperability of the Verifier Standard

> **Acronyms:** accessible pointed graph (APG); Anti-Foundation Axiom (AFA);
> abstract syntax tree (AST); directed acyclic graph (DAG);
> deletion resolution asymmetric tautology (DRAT); grounded decision certificate (GDC);
> linear resolution asymmetric tautology (LRAT); resolution asymmetric tautology (RAT);
> reverse unit propagation (RUP); Boolean satisfiability problem (SAT);
> strongly connected component (SCC); unsatisfiable (UNSAT);
> Verifier Standard (VSTD).

The Verifier Standard (VSTD) establishes portable, bounded, refutable evidence about
computational claims. VSTD standardizes claim boundaries and portable result semantics
across domain verifiers without replacing their native work.

This document details the concrete mathematical foundations that underpin VSTD:
1. `hypermath` (primitive algebraic kernel, quadrilateral semantic filtration, Lean 4 formalization);
2. `ordinatics` (exact ordinal arithmetic below $\omega^\omega$, Veblen hierarchies, inductive termination metrics);
3. `grounded-hyperset-theory` (Aczel's Anti-Foundation Axiom (AFA), accessible pointed graphs (APGs), Paige-Tarjan bisimulation quotients, Strongly Connected Component (SCC) condensation);
4. `grounded-hypercalculi` (six extended calculi spanning Language, Meta, Hyper, Ordinal, Real Analysis, and Verification / Oracle domains).

Together, these foundations provide the formal grounding for VSTD numbered profiles
`VSTD-1..5` (object mechanics), collection dynamics `VSTD-Graph-1..5`, kernel termination
bounds, and refutation backends.

## 1. Grounding VSTD Object Mechanics (Numbered Profiles VSTD-1 through VSTD-5)

VSTD object mechanics define a cumulative sequence of numbered profiles over named
closure coordinates:

| Profile | Focus | Mathematical Foundation Anchor | Mechanism & Invariant |
|---|---|---|---|
| `VSTD-1` | Digest identity & parseable structure | `hypermath` (AST ground syntax) | Content-addressed serialization, canonical byte identity, unambiguous grammar parsing. |
| `VSTD-2` | Semantic boundary declaration | `hypermath` (Quadrilateral filtration) | Strict separation of derivation path ($=$), outcome congruence ($\equiv$), continuation similarity ($\sim$), and wrap valuation ($W$). Prevents unearned semantic upgrades. |
| `VSTD-3` | Deterministic re-execution | `ordinatics` & `grounded-hypercalculi` (Meta Calculus) | Term rewrite system convergence, deterministic evaluation under declared resource budgets, replayable trace generation. |
| `VSTD-4` | Independent kernel verification | `ordinatics` (Termination metrics) & `hypermath` (Lean 4 combinators) | Grounded decision certificates (GDC), unit propagation, Lean 4 proof checking with zero ungrounded axioms (`sorryAx`). |
| `VSTD-5` | Corroborated multi-verifier consensus | `grounded-hypercalculi` (Verification Calculus) | Multi-oracle verification, independent checker agreement without shared solver code. |

### 1.1 The Quadrilateral Filtration and VSTD Claim Discipline

A core tenet of VSTD is that an evaluation outcome must not erase the computational
derivation that produced it. In `hypermath`, this is formalized via the four-tier
relation hierarchy:
\[
(e_1 = e_2) \implies (e_1 \equiv e_2) \implies (e_1 \sim e_2) \implies (W(e_1) = W(e_2)).
\]
In VSTD claim discipline:
- `VSTD-1` establishes syntactic derivation identity ($=$);
- `VSTD-2` declares whether an adapter preserves syntactic structure ($=$), denotes algebraic congruence ($\equiv$), or represents behavioral continuation similarity ($\sim$);
- Coarse homomorphic projections (such as scalar assurance scores or wrap maps $W$) are explicitly loss-declared, forbidding an adapter from silently upgrading $W(e_1) = W(e_2)$ into claim equivalence.

## 2. Grounding VSTD Collection Dynamics (Profiles VSTD-Graph-1 through VSTD-Graph-5)

While object profiles govern individual receipt records, VSTD collection dynamics
govern multi-artifact evidence graphs, lineage propagation, and assurance event trails.
This axis is anchored in `grounded-hyperset-theory`:

### 2.1 Accessible Pointed Graphs (APGs) and Aczel's AFA

In VSTD-Graph architectures, dependency networks and refutation derivations are
formalized as Accessible Pointed Graphs (APGs):
\[
G = (V, E, r)
\]
where vertices $V$ represent evidence artifacts or claim coordinates, directed edges $E$
represent prerequisite dependencies or derivation steps, and $r \in V$ is the root claim.

Under classical set theory with Foundation (Regularity), circular dependencies or recursive
state definitions generate ill-founded membership trees. Under Aczel's Anti-Foundation
Axiom (AFA), every APG depicts a unique set:
\[
d(v) = \{d(u) : (v, u) \in E\}.
\]
This allows VSTD to represent mutual dependencies, coinductive proof loops, and self-referential
assurance networks with rigorous, paradox-free set-theoretic semantics.

### 2.2 Paige-Tarjan Bisimulation and Canonical Graph Minimization

Two evidence graphs depict identical semantic structures if and only if they are
bisimilar ($G_1 \approx G_2$). Using Paige-Tarjan relational partition refinement,
VSTD computes the maximal bisimulation quotient in $O(|E| \log |V|)$ time, collapsing
redundant branching and identical sub-derivations into a unique minimal strongly extensional
quotient graph $G^* = G / \approx$.

### 2.3 Strongly Connected Component (SCC) Condensation and Confluence

To analyze macroscopic dependency stratification, VSTD uses Tarjan's linear-time algorithm
to contract cyclic dependency components into an acyclic Directed Acyclic Graph (DAG)
condensation $G_{\mathrm{SCC}}$:
- Contraction of cyclic strongly connected components contracts intra-component loops
  into well-founded stages.
- Confluence testing: A state trajectory in refutation search is confluent if and only if
  its SCC condensation contains exactly one terminal SCC (`terminal_sccs`). This enables
  linear-time determination of whether competing proof-search branches reach a unified
  normal form.

### 2.4 Typed Assurance Events: TRUST, RUST, and ROT

In `VSTD-GRAPH-ASSURANCE-1`, evidence propagation is governed by typed event chains:
- `TRUST`: Mechanism-earned forward artifact support along directed edges in the APG.
- `RUST`: Inverse-direction diagnostic traversal from a descendant deviation toward
  recorded ancestors.
- `ROT`: Typed, time-indexed degradation of current admissibility without rewriting
  historical evidence bytes.

## 3. Kernel Termination Bounds via Ordinal Arithmetic

Rung 4.7 of VSTD mandates strict kernel isolation: the reference proof checker
(`src/verifier/core/kernel.py`) must remain under 400 executable statements and share no
heuristics or solvers with proof producers.

To guarantee that the kernel always halts deterministically on all inputs without
relying on runtime timeouts or unbounded recursion, VSTD relies on `ordinatics`:
1. **Cantor Normal Form Stage Semantics:** Proof elaboration steps, unit propagation
   chains, and clause resolution derivations are mapped to ordinals strictly below
   $\omega^\omega$:
   \[
   \alpha = \omega^k a_k + \dots + \omega a_1 + a_0 < \omega^\omega.
   \]
2. **Well-Founded Descent:** Because the strict order $<$ on ordinals below $\omega^\omega$
   is well-founded, every valid derivation step strictly decreases the ordinal rank:
   \[
   \alpha_{t+1} < \alpha_t.
   \]
   By transfinite induction, no infinite reduction sequence exists, proving deterministic
   termination within the declared statement and step budget.
3. **Stratified Satisfaction Predicates:** Truth predicates are stratified as
   $\mathsf{Tr}_\alpha$, ensuring that verification reflection never evaluates an
   unstratified self-referential truth predicate.

## 4. Refutation Backends and Proof Verifier Soundness

VSTD interfaces with multiple formal refutation backends, each anchored in the
mathematical calculi:

### 4.1 Boolean Satisfiability and Clausal Refutations

VSTD natively checks propositional unsatisfiability (UNSAT) certificates through
standardized clausal refutation formats:
- Reverse unit propagation (RUP) and deletion resolution asymmetric tautology (DRAT);
- Linear resolution asymmetric tautology (LRAT) hint-guided proof checking;
- Davis-Putnam-Logemann-Loveland (DPLL) trace certificates.

The reference kernel validates unit propagation directly using isolated, non-deduplicated
propagation logic.

### 4.2 Interactive Theorem Provers (Lean 4)

Via `hypermath`, VSTD anchors higher-order equational and inductive reasoning directly into
Lean 4:
- The cycle completion target ($S \equiv \mathbf{Simulation}\ (f2f\ (f2f\ \mathbf{deriver}))\ \mathbf{deriver}$)
  is resolved via constructive combinator synthesis ($D \equiv \mathbf{fix}(f2f \circ f2f)$).
- Proved by definitional equality (`rfl`) in Lean 4 without ungrounded axioms (`sorryAx`).
- Binds the exact compiler version and kernel binary digest into the resulting receipt.

### 4.3 Language and Metamath Proof Checking Soundness

Via `grounded-hypercalculi` (Language Calculus), VSTD incorporates Metamath database
proof checking (`MetamathDatabase`) enforced against adversarial attacks:
- Mandatory hypothesis discharge: axioms cannot drop declared hypotheses;
- Mandatory theorem proof checking: citing a theorem requires validating its proof;
- Root connective parsing: modus ponens splitting strictly at parenthesis depth zero;
- Acyclicity enforcement: citation cycles are strictly detected and rejected.

### 4.4 Oracle Towers and Leapfrog Computations

Via `grounded-hypercalculi` (Verification and Oracle Calculus), VSTD formalizes
relativized computation:
- Enforces strict capability boundaries along the Turing jump hierarchy ($\mathbf{0}, \mathbf{0}', \dots, \mathbf{0}^{(\omega)}$);
- Bounded leapfrog evaluation under explicit stage budgets;
- Emitting immutable Grounded Decision Certificates (GDC) with header, grounding, and
  decision payloads.

## 5. Architectural Synthesis

The relationship between the four mathematical foundations and VSTD is summarized below:

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                       THE VERIFIER STANDARD (VSTD)                          │
│        Meta-Verification Envelope • Portable Receipts • Claim Boundaries    │
└───────────────┬───────────────────────────────┬─────────────────────────────┘
                │                               │
        [Object Mechanics]              [Collection Dynamics]
           VSTD-1..5                       VSTD-Graph-1..5
                │                               │
        ┌───────┴───────┐               ┌───────┴───────┐
        ▼               ▼               ▼               ▼
 ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
 │  hypermath  │ │  ordinatics │ │  grounded-  │ │  grounded-  │
 │             │ │             │ │  hyperset-  │ │  hyper-     │
 │             │ │             │ │   theory    │ │  calculi    │
 └──────┬──────┘ └──────┬──────┘ └──────┬──────┘ └──────┬──────┘
        │               │               │               │
  Quadrilateral    Termination    Aczel AFA &     6 Extended
   Filtration        Bounds &         APG          Calculi &
    & Lean 4         Veblen       Bisimulation     Relativized
   Quine Terms      Ladders        Quotients         Oracles
```

By unifying these four mathematical disciplines under a common verification language,
VSTD provides an evidence-governed foundation for both finite software verification and
transfinite cognitive architectures.
