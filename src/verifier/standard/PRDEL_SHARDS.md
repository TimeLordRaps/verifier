# Bounded explanation compilation shards

Pull Request Domain Explanation Language (PRDEL); identifier (ID); JavaScript
Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256).

The opt-in `verifier.runtime.prdel_shards.compile_prdel_shards` route retains the
same independently selected commits, requirements, source obligations, supported
predicates, rule results and residuals as compilation. It serializes a separate
`verifier-prdel-compilation-manifest-1` parent and ordered
`verifier-prdel-document-shard-1` artifacts. The existing version-one compiler
and gate retain their single-document byte bound and behavior.

Every artifact, including the manifest, must fit the existing 32 MiB document
ceiling. Snapshot, file, source-region, graph-analysis, explanatory-text, record
claim and rule-operation caps remain unchanged. Partition traversal consumes the
remaining rule-operation budget. A single oversized row or manifest, incomplete
source observation or exhausted partition budget yields no trimmed packet.

The parent retains the complete document header, including every impact-graph
frontier and exact binding, and the complete compilation header, including every
required and optional residual. Each obligation and corresponding record occurs
exactly once across deterministically ordered shards. All selected source IDs
are listed explicitly; digest, byte count, order, binding, omission and duplicate
checks precede reconstruction. Reconstructing an intact packet establishes only
retention. `validate_prdel_shards` must independently replay the exact source and
selected inputs before reporting the compilation status. Known failures and
required UNKNOWN findings remain blocking; optional author motivation remains
optional. No source scope or predicate meaning is changed by partitioning.

This representation supplies no execution evidence, complete relationship
discovery, command-line gate admission, human acceptance or publication authority.
The legacy gate does not admit a manifest as a version-one description. A caller
serializes the manifest and each shard separately as canonical immutable bytes;
the returned Python container is not one enlarged serialized document.
