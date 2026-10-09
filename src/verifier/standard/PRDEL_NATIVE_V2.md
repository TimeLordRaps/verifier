# Pull Request Domain Explanation Language Native Version 2 Selection

Pull Request Domain Explanation Language (PRDEL) native version 2 is an opt-in
development candidate over one exact selected source snapshot. It is separate from
the historical `verifier-prdel-compilation-shards-2` ordered-vector successor. This
selection does not broaden or replace
`profiles/prdel-manifest-2-selection.json`.

## Selected behavior

The selected native document route is:

- `generate_prdel_v2`, `validate_prdel_v2`, and `render_prdel_v2` in
  `runtime/prdel.py`;
- `build_source_bound_impact_graph` in `runtime/prdel_graph.py`;
- `partition_prdel_v2_document`, `compile_prdel_v2_shards`,
  `reconstruct_prdel_v2_document`, and `validate_prdel_v2_shards` in
  `runtime/prdel_v2_shards.py`; and
- the explicit `verifier-prdel-2` dispatch in `runtime/gate.py`.

Generation and validation recompute exact selected source and requirement bindings.
The source-bound impact projection keeps changed-reachable relationships and required
unresolved frontiers. Missing, dynamic, external, parse-bounded, traversal-bounded,
or output-bounded relationships remain `UNKNOWN`; prose cannot close them. The private
shard transport partitions aligned obligation/record pairs while retaining the complete
impact graph in the manifest. Transport integrity is not gate clearance.

## Bounds

The selected implementation retains these ceilings:

- document: 33,554,432 bytes; description and aggregate packet: 67,108,864 bytes;
- snapshot: 67,108,864 bytes; file: 4,194,304 bytes; abstract syntax tree (AST)
  source: 524,288 bytes;
- files and changed regions: 10,000 each;
- default source-bound graph: 10,000 nodes, 20,000 edges, 200,000 counted
  operations, and 8,388,608 output bytes;
- private transport ceilings: 40,000 analysis nodes, 200,000 analysis edges,
  20,000,000 counted operations, 33,554,432 output/artifact bytes, and
  67,108,864 aggregate packet bytes.

These are input, traversal, and materialization limits. They are not wall-clock,
universal memory, semantic-completeness, or runtime-correctness proofs. Exhaustion
does not become a passing result.

## Unsupported capabilities

The version-2 command-line interface (CLI) supports native template generation and
exact validation. It fail-closes as `UNKNOWN` for version-2 rule compilation and
definitions, preventative comparison, explicit render or impact-directed acyclic-graph
tool operations, and manifest/shard selectors. The separately selected private Python
shard transport does not make those CLI selectors available. The version-1 compiler in
`runtime/prdel_rules.py` remains version 1 and must not be cast as a version-2 compiler.

## Compatibility and claim boundary

`verifier-prdel-1`, `verifier-prdel-cli-1`, and the historical PRDEL manifest-2
ordered-vector contract keep their existing meanings and defaults. A version-1 document,
compiler envelope, report, or shard packet cannot carry version-2 source-bound meaning.
Cross-version substitution is rejected.

This selection binds exact bytes and declares a finite development-candidate surface.
It does not authenticate historical execution, establish requirement authority,
semantic completeness, whole-estate impact completeness, complete objective coverage,
runtime correctness, human acceptance, release authorization, or overall safety.
Its semantic completeness is `UNKNOWN` and `release_authorized` is false.
