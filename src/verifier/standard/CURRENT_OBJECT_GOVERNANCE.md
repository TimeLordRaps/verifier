# Current OBJECT-8.1: selected namespace-admission governance decision

Verifier Standard (VSTD) coordinate `OBJECT-8.1` has one experimental,
versioned, bounded proposition. For an externally selected canonical OBJECT
record, namespace identifier, policy revision and evaluation time, the exact
retained decision envelopes contain a configured quorum of distinct Ed25519
(Edwards-curve digital signature algorithm with a 255-bit field) approving
actors. A separate configured status key signs a fresh revocation view; no
selected approval is revoked and no selected veto exists. The verifier
reconstructs the record, policy and evidence commitments and rechecks every
signature. Time is integer Coordinated Universal Time (UTC) Unix seconds;
counts are dimensionless and limits on inputs are bytes.

The policy and evaluation time are independently selected checker inputs.
The policy contains public keys, quorum, scope, revision and effective
interval. Its issuer and the clock source are **not authenticated by this
objective**. PASS means the selected public-key statements meet the selected
computational rule. It does not prove legal authority, legal or ethical
compliance, human agreement, actual namespace admission, execution, registry
completeness, or enforcement. It does not close the whole governance tier,
OBJECT profile, privacy, consent or security obligations. Other OBJECT-8
objectives remain unregistered.

The exact subject is the canonical namespace record digest. Operand targets,
if any, are part of that record but are not resolved by this check. The
decision signatures bind the selected policy digest, record digest,
namespace, action, actor, decision identifier and validity interval. A
separate status signature binds the policy digest, observation interval and
finite revoked-decision list. No private key is retained in a certificate.

PASS requires valid configured signatures, distinct configured actors,
unexpired approvals, an in-force selected policy, a fresh status snapshot,
quorum and no veto or selected revocation. A false exact binding, unauthorized
key, invalid signature, duplicate actor, veto, revoked decision or quorum
shortfall is FAIL. Missing retained evidence, status, signature backend or a
stale status view is UNKNOWN; it cannot be promoted to PASS. If a prior
positive certificate cannot be replayed because the signature backend is
unavailable, the replay status is UNAVAILABLE and the current result is
UNKNOWN, not a reproduced verdict or an accusation of forgery. A substituted
request, policy, mechanism, certificate or claimed verdict is REJECTED at the
public replay boundary. A reproduced certificate always retains the
separate result status.

The public route is selected by semantic version
`verifier-current-object-obligations-1`, objective `OBJECT-8.1`, and
represented kind `OBJECT`. The command-line checker requires externally
selected request and policy files. The certificate retains the exact canonical
evidence bytes and result so a reader with the selected policy can recompute
the bounded proposition. Its record and signatures are public; this format is
unsuitable for confidential governance witness material. Publisher identity,
consent and publication must be checked elsewhere.

The public wrapper uses `verifier-current-object-route-replay-2`. Before returning
UNAVAILABLE, replay rejects carried result, evaluation and observation fields that
contradict independently selected policy or retained record bindings. Those
comparisons do not authenticate signatures or reproduce a prior positive result.
