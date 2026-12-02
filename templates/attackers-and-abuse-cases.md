# Attackers and Abuse Cases

A STRIDE row that says "an attacker" is a topic, not a threat.
Name the attacker, and the abuse case becomes concrete: who they
are, what they already have, what they want, and what stops them.
Microsoft's Threat Modeling Tool and Google's process both start
from the same place — the attacker model is part of the system
description, not an afterthought. OWASP's cheat sheet lists misuse
and abuse cases as a first-class technique alongside STRIDE: valid
workflows performed out of order, repeatedly, concurrently, or for
an unintended outcome.

## Attacker personas

Write one row per persona. Capabilities are what the persona can
already do *before* the attack starts; motivation is what makes
the attack worth their time.

| Persona | Capabilities | Motivation | Example in this system |
|---------|-------------|------------|------------------------|
| **Opportunistic outsider** | Network access only; no credentials; can send requests and read public responses | Low effort, any payoff | Guesses an approval ID; probes an admin endpoint |
| **Malicious data source** | Controls content the system ingests — a file, a web page, an API response | Get the agent to act on their instructions | Plants an indirect prompt injection in a file |
| **Curious / careless insider** | Legitimate access to one agent or one tenant; knows the system | Curiosity, convenience, or a shortcut | Reads a file outside their scope that happens to be in the sandbox |
| **Compromised agent** | Holds a stolen agent key; acts with that agent's full policy | Use the agent's tools as their own | Calls tools as the agent until the key is revoked |
| **Malicious operator / admin** | Admin key or local file access | Change policy quietly; cover tracks | Widens an allowlist; edits the audit log |
| **Supply-chain attacker** | Controls a dependency, a tool, or a model the system loads | Code execution inside the trust boundary | Ships a poisoned tool the agent is allowed to use |

Delete personas that do not apply; add ones that do. The test is
whether a STRIDE row can name one of these personas as its
attacker. If it cannot, either the persona list or the threat is
vague.

## Abuse cases

An abuse case is a user story written by the attacker:

> *As a [persona], I want to [action], so that [outcome].*

Write one per top threat. It forces the same discipline as a STRIDE
row — attacker, path, asset — in a sentence a non-security reader
can follow.

> The three abuse cases below are examples from the Doorkeeper worked example ([examples/doorkeeper-threat-model.md](../examples/doorkeeper-threat-model.md)), included to show the shape. Replace them with your own system's abuse cases — do not keep Doorkeeper's scenarios in a model of a different system.

| ID | Abuse case | STRIDE ref |
|----|-----------|------------|
| A-01 | As a malicious data source, I want to plant instructions in a file the agent reads, so that the agent exfiltrates secrets while acting in policy. | I-01 |
| A-02 | As a compromised agent, I want to use a stolen key to call the tools of the agent it belongs to, so that I act with its full policy. | S-01 |
| A-03 | As a curious insider, I want to read a sensitive file that happens to sit inside the sandbox, so that I learn something I should not see — without breaking any rule. | E-01 |

## What abuse cases catch that STRIDE misses

STRIDE is systematic; abuse cases are adversarial. The two shapes
STRIDE most often misses are:

- **Valid workflow, wrong order** — an approval granted, then the
  policy changed, then the approval executed against stale policy.
  (Fixed by re-validating at approval time; the abuse case is what
  makes the ordering visible.)
- **Valid workflow, repeated** — a destructive request re-submitted
  until the approval queue is flooded and a real approval is
  clicked in haste. (A rate limit per tool does not stop this; a
  cap on pending approvals does.)
