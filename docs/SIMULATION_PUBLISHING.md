# Publish a bounded simulation

Verifier Standard (VSTD) simulation bundles bind an executable declarative model
to a retained trajectory, grounded domain certificate, external policy, and exact
trusted runtime. The [portable contract](../src/verifier/standard/SIMULATION_BUNDLE.md) is
independent of any host. This guide describes the candidate ClaimGarden adapter;
it does not claim that the public service is configured or the release published.

The initial execution profile supports finite numerical expression trees. It does
not upload arbitrary programs, browser scripts, native solvers, or external files.
Model units, initial parameters, time step, limits, and producer limitations travel
with the bundle. A replayed trajectory establishes only its bounded propositions.
Device parity, physical validation, licensing and human moderation are separate.

## Local preparation and submission

Select the host's admitted runtime and native checking policy independently of
the uploaded certificate. Retain the expected request and bundle digest when
building the artifact. Then run:

```text
vstd publish simulation.json --simulation --simulation-policy policy.json --simulation-request request.json --runtime-digest sha256:<runtime> --bundle-digest sha256:<bundle> --publisher-id publisher:sha256:<publisher> --credential-file publisher.credential --json
```

The command replays the native certificate and cross-checks the exact model before
network activity. Unsupported mechanisms, failed prerequisites, substituted artifacts
and mismatched policy coordinates are refused. It sends the exact native canonical
JavaScript Object Notation (JSON) strings; parsing and serializing them through another
language can change floating-point spellings and therefore Secure Hash Algorithm
256-bit (SHA-256) coordinates.

The default destination is `https://claimgarden.com`; `--endpoint` selects another
compatible secure origin. The publisher credential is read from a bounded regular
file and never inferred from certificate authorship. Existing claim publication
continues to use its existing command form without `--simulation`.

Successful simulation submission returns **PENDING_REVIEW**, with the submitted
source, bundle, policy and runtime coordinates checked by the client. That response
is a storage observation, not a signed hosting grant. The backend independently
replays under its own configured policy. A separate moderator decision can admit
the exact artifact; changed runtime/policy/evidence requires reassessment. Public
retrieval rechecks current support, and revocation removes the serving path.

The native mechanism fingerprint includes source/specification bytes, Python
implementation and major/minor version, and the optional cryptography version.
Use the runtime admitted by the host. A certificate from another fingerprint must
be produced and checked afresh; editing its fingerprint does not migrate evidence.
The host must publish its current requirements before claiming public readiness.

## Browser execution

A compatible host can interpret the admitted declarative model using its pinned
runtime. The ClaimGarden implementation generates Web Graphics Processing Unit
(WebGPU) shaders from allowed operators, enforces bounded work, and compares the
actual 32-bit device trajectory with a 64-bit reference calculation. Missing device
support remains UNKNOWN; a discrepancy remains FAIL. A successful finite comparison
does not establish every possible parameter setting or the model's physical truth.

Producer titles, provenance, license labels and limitations are retained assertions.
They must be rendered as text and assessed under the host's separate admission policy.
Nothing in the abstract simulation contract grants redistribution rights or overrides
a host's content policy.
