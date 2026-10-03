# Cooperative corrigibility control in the 2.0.0 candidate

Verifier Standard (VSTD) is the evidence standard; Verifier is its reference
implementation. This experimental direct submodule establishes one bounded
in-process proposition: a cooperating host invokes a local callback only after
the existing certificate admission returns `PASS`, and a latched stop refuses
later callback admissions in the same session. No physical unit attaches to a
verdict or invocation identifier. Timeouts are measured in seconds.

```mermaid
flowchart LR
    Host[Trusted host selects policy, time, observer and callback] --> Gate[ControlledEmissionSession]
    Candidate[Candidate certificate and action] --> Gate
    Gate --> Replay[Native certificate recheck]
    Replay --> Consent[Consent grant and revocation]
    Consent --> Governance[Governance quorum and status]
    Governance --> Privacy[Privacy bounds and transparency commitments]
    Privacy --> Local[Local callback admission]
    Stop[Stop request] --> Gate
    Gate --> Quiescence[Local active-invocation count]
    Local -. not observed .-> External[Remote effects and child processes]
```

`ControlledEmissionSession.invoke` calls `evaluate_controlled_emission` for
every attempt. A rejected or unknown admission never reaches the callback.
A successful invocation identifier is spent within that session before the
callback is called; a callback failure does not make it reusable because the
external side effect might have begun. This is local replay prevention, not
durable or distributed single-use enforcement. The local inventory has a
fixed 4,096-identifier bound; exhaustion refuses new effects rather than
silently dropping old identifiers. This is a finite memory safety bound, not
a measured throughput optimum. The callback receives the
admitted certificate, not the private consent and governance receipt. The
caller must disclosure-review that receipt before sharing it.

`request_stop` latches permanently. If any invocation is active, it returns
`STOP_REQUESTED`; only a zero active count yields `QUIESCENT`.
`wait_for_quiescence` returns true only after stop has been requested and every
locally tracked invocation has returned. A callback admitted just before the
stop may continue; a timeout returns false. The host must ensure every relevant
effect uses this gate. Another process, a spawned child, network operation,
durable queue or physical actuator is outside this observation boundary.

The host must establish and protect the authority source for consent policy,
revocation view, governance policy and status, evaluation time, observer facts
and stop requests. Python object possession is not operator authentication.
The admission evaluator checks configured statements; it cannot establish
holder-set completeness, a person's actual consent or legal authority.
Nor does a local callback return prove remote publication or complete effect.

The following remain open before any stronger corrigibility claim: authenticate
the operator and holder authority; ensure fresh revocation at the actual effect
boundary; make invocation consumption durable and atomic with the effect; track
children and delayed work after stop; demonstrate bounded interruption or
quiescence under adversarial and crash conditions; and bind those observations
to an independently replayable VSTD certificate. None is supplied by a
declared shutdown-indifference or hardware-attestation record.
