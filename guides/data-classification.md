# Data Classification — What Are We Protecting, and Where Does It Live?

This guide is the data-centric half of a threat model, drawn from
NIST SP 800-154 (*Guide to Data-Centric System Threat Modeling*).
STRIDE asks what can go wrong with each component. NIST asks a
different question first: *for this specific data, where does it
live, where does it travel, and what happens if it is stolen,
corrupted, or destroyed?* A system-level model can miss a data
type that only exists in one flow; a data-centric pass catches it.

Use it when the system handles anything worth stealing: secrets,
credentials, PII, financial data, or intellectual property. For a
system with no sensitive data, one line saying so is enough.

## 1. Classify each asset

| Class | Meaning | Examples |
|-------|---------|----------|
| **Restricted** | Disclosure or loss causes severe harm: breach, legal exposure, total compromise | API keys, private keys, admin credentials, SSNs, full card numbers |
| **Confidential** | Disclosure causes serious harm to one user, tenant, or the operator | User PII, session tokens, internal file contents, audit records |
| **Internal** | Disclosure is embarrassing or useful to an attacker, but not directly harmful | Config values, internal hostnames, non-sensitive logs |
| **Public** | Disclosure causes no harm | Public documentation, public API responses |

If you cannot decide between two classes, take the higher one.
Downgrading a class later is a decision; upgrading it after an
incident is a post-mortem.

## 2. Map authorised locations

For each Restricted or Confidential asset, list every place it
legitimately exists. NIST names five location types; use all five,
because data hides in the ones you forget:

| Location type | What to list |
|---------------|-------------|
| **Storage** | Where it rests: files, databases, caches, logs, backups |
| **Transmission** | How it moves: HTTPS calls, internal function calls, log shipping |
| **Execution environment (processing)** | Where it is in memory or being transformed: scanner input, redaction, eval runs |
| **Input** | How it enters: tool arguments, file reads, API responses, operator entry |
| **Output** | How it exits: agent responses, audit records, error messages, stats |

A location that is not on this list is an *unauthorised* location —
if the data shows up there, something has gone wrong. That is the
test: the audit log should never be a location for a secret, and
an error message should never be a location for a credential.

## 3. State the CIA objective per asset

For each asset, one line each:

- **Confidentiality:** who may see it, and what happens if someone
  else does.
- **Integrity:** who may change it, and what happens if it is
  changed silently.
- **Availability:** what breaks if it is unavailable, and for how long.

The audit log is the classic case where integrity matters more than
confidentiality: the log's value is that it cannot be changed
without detection, not that nobody can read it.

## 4. Data lifecycle

Follow each Restricted asset through its life: creation → storage
→ execution environment (processing) → transmission → use →
disposal. Two lifecycle moments are where models most often miss a
threat:

- **Disposal:** does a deleted secret actually leave the system —
  logs, caches, backups, eval fixtures? A secret in a test fixture
  is a secret in the repo.
- **Execution environment (processing):** the moment a secret is
  *read* in order to be redacted, it has already been seen by the
  component doing the redacting. Redaction bounds the spread; it
  does not undo the read.
