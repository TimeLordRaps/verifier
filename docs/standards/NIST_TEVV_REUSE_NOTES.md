# NIST TEVV reuse notes from the VSTD/SCITT work

> **Status:** preparatory notes only. Not a NIST submission, recommendation,
> endorsement claim, or substitute for reading the exact future comment request.

## Reusable distinctions

| Distinction | Reusable statement | Executable evidence |
|---|---|---|
| Evaluation outcome versus verification | A reported score or outcome is not yet a verified proposition. Verification needs an exact claim coordinate, evidence, method, and bound. | `tests/test_scitt_interop.py`; `tests/test_scitt_crypto_example.py` |
| Evidence identity | Evidence must be bound to exact bytes/subject/artifact role; name or proximity is insufficient. | Artifact-transplant and mutated-artifact cases; Derived Subjects tests |
| Claim scope | Subject identity does not bind predicate, parameters, or excluded claims. | `test_parameter_change_does_not_redefine_subject_but_full_binding_fails` |
| Bounded verification | PASS/FAIL applies only inside the declared verifier fragment and resource/evidence bounds. | VSTD-4 checker and budget-zero crypto example |
| Explicit UNKNOWN | Missing evidence, unsupported verifier, stale/conflicted input, and budget exhaustion remain distinct and cannot be guessed away. | `tests/test_scitt_evidence_profiles.py` |
| Evidence/provenance distinction | Integrity or registration proves which bytes were recorded and by whom; it does not establish lineage, authority, or payload truth. | `SCITT_SEMANTIC_BOUNDARY.md` and reverse adapter `NOT_EVALUATED` tests |
| Machine-verifiable receipts | Keep the computational receipt and the transparency/inclusion receipt as two typed artifacts with different propositions. | `examples/scitt_interop/generated/` |

## One executable example

```powershell
python examples/scitt_interop/demo.py boundary `
  --output examples/scitt_interop/generated
```

Expected decisive fields:

```json
{
  "scitt_signature_and_inclusion_receipt_original": "PASS",
  "scitt_signature_and_inclusion_receipt_after_external_artifact_mutation": "PASS",
  "vstd_original_exact_artifact_composition": "PASS",
  "vstd_mutated_artifact_composition": "FAIL"
}
```

Interpretation: the authentic Signed Statement and inclusion Receipt still verify
for the statement they bind. Attempting to reuse that evidence for different
artifact bytes fails the bounded computational composition. This is a compact TEVV
example of why record integrity, evaluation outcome, and verified claim must remain
separate.

## Future NIST-use cautions

- Recheck the exact NIST request, definitions, deadline, and submission rules before
  drafting any comment.
- Do not present VSTD or this experimental profile as externally adopted.
- Do not call full-disclosure receipts zero-knowledge proofs.
- Preserve measured, specification-derived, inferred, proposed, and unknown claims
  as different evidence classes.
- Use the executable example and a small number of exact recommendations rather than
  a general standards manifesto.
