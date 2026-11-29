# Risk-Rating Guide

Rate **impact** and **likelihood** separately, then combine them.
Never rate "risk" directly — a single risk number hides which half
you are unsure about, and a reviewer cannot challenge it.

## Impact

Impact is what happens *if* the threat succeeds, ignoring how likely
it is.

| Rating | Meaning | Examples |
|--------|---------|----------|
| **High** | System-wide or irreversible harm: data breach of secrets / PII, unauthorised money movement, total compromise, loss of the audit trail, remote code execution | Secrets exfiltrated; admin policy rewritten; audit log destroyed; arbitrary command execution |
| **Medium** | Bounded harm to one user, one tenant, or one component: a single account compromised, a single record leaked, a single service degraded | One agent's key abused; one file read outside its scope; one service slowed |
| **Low** | Minor harm: a misleading log line, a single failed request, a nuisance | A forged reason string; a single blocked call; a cosmetic error |

Ask: "If this succeeds once, what is the worst honest outcome?"
If the answer involves secrets, money, or the loss of evidence,
it is High.

## Likelihood

Likelihood is how easily an attacker gets there, given the system
as it is — not as it should be.

| Rating | Meaning |
|--------|---------|
| **High** | The normal case, not an edge case. The attacker needs no special position: the data is attacker-controlled by design, the tool is broad by design, or the attack is a known, scripted pattern |
| **Medium** | Requires a specific position or a mistake: a stolen key, a compromised third party, a misconfiguration, a paraphrase a detector misses |
| **Low** | Requires several things to go wrong at once, or a capability the attacker is unlikely to have: guessing a full UUID *and* bypassing admin auth, or breaking a well-tested parser |

Ask: "What does the attacker need that they do not already have?"
If the answer is "nothing — the input is theirs by design", it is
High. Tool output in an LLM-agent system is the classic High:
it is attacker-controlled by definition.

## Risk matrix

|  | Likelihood: Low | Likelihood: Medium | Likelihood: High |
|---|---|---|---|
| **Impact: High** | **Medium** | **High** | **High** |
| **Impact: Medium** | **Low** | **Medium** | **High** |
| **Impact: Low** | **Low** | **Low** | **Medium** |

Use the matrix, then adjust by one step if there is a reason to —
and write the reason down. A matrix that is never overridden is a
checklist; a matrix overridden silently is a guess.

## Residual risk

Residual risk is the risk *after* the mitigation, rated on the same
matrix. A mitigation usually lowers likelihood (validation, rate
limits) or impact (redaction, sandboxing, approval gates), rarely
both, and almost never to zero.

- If a mitigation is **Implemented**, rate the residual from what
  the code actually does — including its documented gaps.
- If a mitigation is **Partial**, the residual stays close to the
  original risk; say which half is unmitigated.
- If a mitigation is **Proposed**, the residual *is* the original
  risk. A plan is not a control.

Rank by residual risk. The top of the list is what you fix next.
