# Portable declarative simulation bundles

Verifier Standard (VSTD) generative simulation specification (VSTD-SIM) bundles bind an
executable declarative model to finite grounded evidence. JavaScript Object Notation
(JSON) encodes the document; Secure Hash Algorithm 256-bit (SHA-256) identifies bytes.
This additive format does not change existing simulation receipts or object profiles.

## Contract

`VSTD-SIM-BUNDLE-1` has exactly `schema_version`, `simulation_id`, `execution`,
`description`, `model`, `request`, `certificate`, `files`, and `bundle_digest`.
`execution` has exactly `profile` and `runtime_digest`. The supported profile is
`vstd.sim.declarative.binary64.1`; the runtime reference is selected independently
by the consumer. It identifies the trusted interpreter or compiler implementation,
not an uploaded executable. `files` MUST be the empty list: this profile has no
external files, scripts, imports or executable assets. Other profiles need separately
specified mechanisms and MUST NOT inherit this profile's admission.

`model` has exactly these fields:

- `transition`: the native finite SIM expression trees, keyed by state name.
- `initial_state`: exactly those state names and their finite numeric initial values.
- `units`: exactly those names and nonempty unit labels (at most 128 characters).
- `parameters`: a subset of state names, each with exactly `minimum` and `maximum`;
  these bound optional initial-state controls and MUST contain the initial value.
- `time`: exactly `unit`, positive finite `step`, and integer `max_steps` from 1 to
  4096. Retained causal times MUST equal binary64 `i * step`, starting at zero.
- `numerics`: exactly `reference: "binary64"` and `absolute_tolerance` between zero
  and 0.0001 inclusive, further bounded by the consumer's domain policy.
- `capabilities`: the empty list; no network, storage, imports or arbitrary commands.

There are 1 to 64 state names, each matching `[A-Za-z][A-Za-z0-9_]{0,63}`;
`entropy` is reserved for the explicit transition entropy input. Numeric values
are finite with absolute magnitude at most 10^100. Trees contain numeric leaves,
exact `{var: name}` references, or exact `{op, args}` nodes. Operators are `abs`,
`neg`, `add`, `sub`, `mul`, `div`, `min`, `max`, `le`, `lt`, `eq`, `ge`, `gt`,
`and`, `or`; the first two have one argument and the others two. Native expression
type rules apply. Expressions have at most 32 nested operations; static traversal
allows 16384 nodes and a reference trajectory allows 1000000 charged operations.
Unknown fields, variables, nonfinite values and malformed shapes are rejected.
Unsupported operators or exhausted execution bounds cannot establish a pass.

`request` is the externally selected native SIM request. Its subject MUST equal
`simulation_id`. `certificate` is the complete grounded domain certificate, replayed
under an independently selected domain policy. The model transition and initial
state MUST equal the certificate artifact's corresponding fields; reference replay
MUST reproduce every retained state. If the artifact carries a tolerance, the model
MUST carry exactly that tolerance. The consumer chooses minimum depth (default two,
transition replay and retained-state invariants). Later depths retain their existing
meaning and are not required merely because a simulation is hosted.

`description` contains exactly `title`, `license`, `provenance`, and `limitations`.
Title and claimed license are nonempty text of at most 256 characters; provenance
and limitations are lists of 1 to 16 nonempty text entries of at most 2048 characters.
These are committed producer assertions, not authenticated history, licensing authority
or validated scientific claims. Render them as plain text, never executable markup.
A license may use a Software Package Data Exchange (SPDX) identifier, but the checker
does not establish ownership or permission. A host applies its own licensing policy.

## Identity and checking

`bundle_digest` hashes the canonical JSON of the other eight fields using the existing
native domain canonicalization. Digests use `sha256:` plus 64 lowercase hexadecimal
characters. This serialization preserves Python numeric spellings: consumers in other
languages MUST retain/reconstruct the exact canonical representation or use the
native checker. Ordinary parse-and-stringify in another language is insufficient.
No existing canonicalization or frozen receipt format changes.

`build_simulation_bundle` refuses to build an admitted bundle unless native certificate
replay passes. `recheck_simulation_bundle` additionally requires the externally selected
bundle digest, request, domain policy and runtime digest. Whole-bundle substitution,
forged outcomes or changed executable semantics return `REJECTED`. Missing supported
computation or exhausted bounds remains `UNKNOWN`; a reproduced native failure remains
`FAIL`. A pass binds only the exact supplied coordinate.

## Execution and hosting boundaries

Binary64 specifies the reference interpreter, not a graphics processing unit (GPU).
A WebGPU implementation using binary32 requires separately retained device execution
and bounded numerical parity observations; this bundle checker does not produce those
observations. `device_execution`, `parameter_sweep` and `object_profile_conformance`
remain `NOT_ESTABLISHED`. Changed initial controls can be executed within bounds, but
a certificate for one initial state does not certify that parameter sweep.

Unit labels declare dimensions but are not a dimensional-analysis proof. Finite trace
invariants do not establish universal correctness, physical validity, isolation, content
moderation or safe resource use. A host separately pins its runtime and admission
policy, enforces isolation and resource limits, and communicates its reasons and limits.
Host-specific moderation and publication states are not VSTD-SIM semantics.

The scalar-integrator `fixture()` in `tests/test_simulation_bundle.py` constructs a
portable specimen and externally selected policy for independent implementations.
