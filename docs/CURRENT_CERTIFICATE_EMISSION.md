# Current-certificate emission eligibility

This local bridge applies to the current Simulation (SIM) finite-confinement
certificate and HYPER finite operand-closure certificate. The generic privacy
no-redaction guard also covers the current `OBJECT-1.1` generic-facets certificate
and `VERIFIER-2.1` native simulation-checker and `RECEIPT-9.1` selected receipt-chain
certificates, plus the declared structural-facet, identity-scope and retained
dataset, environment, benchmark, training, model, harness, agent, BOT and full-record
disclosure certificate formats.
It is part of the
Verifier Standard (VSTD) reference implementation, not a whole-tier conformance
claim. Its inputs are canonical JavaScript Object Notation (JSON) certificate
bytes and independently selected request, policy, kind, disclosure surface,
bounds, and observer context. Byte ceilings count encoded bytes; node and depth
limits are dimensionless. Secure Hash Algorithm 256-bit (SHA-256) digests bind
selected values but do not authenticate a host or observer.

The current certificates include `evidence_payloads`, which may contain private
material. HYPER's test fixture retains a private canary in that field. Neither a
top-level field commitment nor a rehashed partial envelope is a selective proof.
Until such a proof format exists, a current certificate is eligible for local
emission assessment only when **every canonical field is admitted with a bound**
and the resulting canonical bytes equal the exact input bytes. Missing, denied,
or withheld fields cause refusal. The generic privacy helper also refuses
redaction of all sixteen current canonical schemas, as it already does for the
legacy canonical domain certificate. Noncanonical selective disclosure remains
available. These guards prevent replay-breaking projections; they do not
add OBJECT, VERIFIER or RECEIPT to the bridge's native route dispatch.

`evaluate_current_certificate_emission` snapshots bounded exact plain selection
values once, before native replay or disclosure evaluation. The kind is selected
by the caller as exactly `SIM` or `HYPER`; no carried request, policy, receipt, or
schema chooses an authority. The selected native rechecker replays the intact
certificate against the external request and policy. The privacy helper then
assesses all fields against the captured disclosure inputs. The bridge requires
whole-byte equality and repeats native replay against the same captured
selection. Unsupported formats, malformed inputs, failed replay, substitutions,
false bounds, changed outcomes, and resource-bound exhaustion refuse admission.
Later benign caller mutation cannot mix the selection within an invocation.

The bundled generic composition screen cannot read a current SIM or HYPER kind
from `request.domain`, because current requests use a different shape. The bridge
reruns that *same listed-pair screen* with the independently selected primary
kind. A `MODEL` co-emission therefore still triggers the listed `MODEL`+`SIM`
risk. Every co-emitted record needs a usable declared object label; an unlabeled
current certificate is refused until an externally bound co-emission descriptor
exists. A declared label is not authenticated by this local helper, and the
screen does not prove general composition safety.

`OBJECT-1.1` names a **generic representation objective**, while its externally
selected `request.object_kind` names the represented subject. A SIM record can
therefore have an OBJECT-facets certificate without becoming a generic OBJECT
kind for disclosure or composition. A future native OBJECT-facets route needs
two independent external selectors: certificate route `OBJECT-1.1` and
represented kind (for example `SIM`, `HUMAN`, or `HYPER`), with the latter bound
to the selected request's `object_kind` and the disclosure surface. Composition
screening must use that represented kind, while native checker dispatch uses the
certificate route. The current bridge intentionally does not dispatch this
incoming candidate until that two-coordinate contract is implemented and tested.

`replay_status = REPRODUCED` means the native computational result reproduced
locally. `computational_status` remains the native `PASS`, `FAIL`, or `UNKNOWN`:
a valid negative or indeterminate certificate can reproduce without becoming
computational `PASS`. This bridge returns no network action, publication receipt,
or permission token. Its generic privacy receipt still says
`certificate_validation = NOT_CHECKED` and
`observer_authentication = NOT_CHECKED`; the distinct bridge replay field is
the only statement about native local reproduction. The helper-source and
bridge-source digests are replay bindings, not loaded-code attestation or an
independent correctness proof.

Rechecking treats the carried result as untrusted data. It requires exact
bundled record types and exact plain scalar/collection values, checks byte,
text, node and depth ceilings before copying or serialization, and captures
the carried result before rerunning any checker. Custom equality methods,
`to_dict` overrides, and later benign caller mutation cannot change the
comparison. Exact recursive type comparison also distinguishes integers from
numerically equal floating-point values and distinguishes the signed floating
zero encodings. The separate snapshot limits are sized for a complete current
certificate and its duplicated local assessment, not just a one-mebibyte
selection descriptor. A mebibyte is 1,048,576 bytes.

The existing [`controlled_emission.py`](../src/verifier/controlled_emission.py)
already composes native replay with privacy, signed consent and governance
decisions for legacy domain certificates. It currently admits only
`verifier-domain-certification-1` and expects `request.domain`; neither current
certificate has that legacy shape. A later current-certificate route must reuse
that **single** consent/governance admission contract: select the exact
certificate-byte digest as the artifact identity, bind the action's object name
and observer context externally, evaluate signed consent and governance under
their own policies, and release the bridge's exact bytes only if the aggregate
controlled admission passes. A `REPRODUCED` FAIL or UNKNOWN is still subject to
the controlled route's computational outcome policy. This module does not
reimplement signatures, grants, quorum, revocation, invocation consumption, or
privacy authority. It does not authenticate caller-supplied observer facts.

Full retained evidence must remain private unless that separate controlled
disclosure decision and destination policy authorize transmission. The bridge
does not establish privacy, consent, governance, physical isolation, ownership,
general composition safety, whole-tier conformance, or correctness beyond exact
local replay. No external execution or transmission occurs here.
