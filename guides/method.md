# The Method

A reusable threat-modeling template with no external dependencies: a six-step method, blank templates, a risk-rating guide, and five worked examples. It generalizes the method used in the companion [Doorkeeper threat model](../examples/doorkeeper-threat-model.md) so it can be applied to any system.

Use it during design reviews when you need a structured threat model in thirty minutes without prior notes.

## The frame: Shostack's Four Questions

Most threat-modeling methods — Microsoft's SDL, OWASP's cheat sheet, Google's threat-modeling practice, and the Threat Modeling Manifesto — organize around the same four questions from Adam Shostack's *Threat Modeling: Designing for Security*:

1. **What are we working on?** — Draw the system.
2. **What can go wrong?** — Enumerate threats against that drawing.
3. **What are we going to do about it?** — Decide a response for
   each threat.
4. **Did we do a good enough job?** — Validate the model and the
   mitigations.

The six steps below are the working version of those four
questions: step 1 scopes question 1, steps 2–3 answer it, step 4
answers question 2, step 5 answers question 3, and step 6 plus the
review guide answer question 4. If you remember nothing else,
remember the questions —
STRIDE, attack trees, and the rest are machinery for answering
question 2, not substitutes for the questions themselves.

## Step 1 — Scope (before you draw)

Google's threat-modeling team starts here, and it is the step most
small models skip: decide what you are modeling, and what you are
*not*. Too large a scope and the exercise drags on without yielding
results; too small and it does not cover enough to matter.

Write down, in the model's header:

- **System and version** — what, and which version of it.
- **Proactive or retrospective** — are you modeling a design
  (the ideal time, before it is built) or an existing system (to
  find its weaknesses)? The method is the same; the honesty about
  what is already built is different.
- **In scope / out of scope** — the components, data flows, and
  data types covered, and the ones explicitly excluded, with a
  reason. A component marked out of scope is a decision a reviewer
  can challenge; an unmentioned component is a gap.
- **Owner and reviewer** — who owns the model, and who reviewed it.
  A model with no reviewer is a draft.

For a very complex system, model top-down: a high-level model first,
then drill down into groups of components. One diagram per feature
beats one diagram of the whole estate.

## Step 2 — Draw the system (15% of the time)

Draw a data flow diagram (DFD) before you list a single threat. A
threat without a data flow is a guess; a data flow without a threat
is just a diagram.

Include, at minimum:

- **External entities** — users, agents, operators, third-party
  services. Anything outside your control.
- **Processes** — the components that transform data (a gateway, an
  API server, a worker).
- **Data stores** — databases, files, logs, caches, queues.
- **Data flows** — labelled arrows: what data, in which direction.
  Number them. You will refer to the numbers in the STRIDE table.

Then draw **trust boundaries**: lines between zones of different
trust. The classic mistake is drawing one boundary around the whole
system and calling it done. Draw a boundary wherever trust changes:
between the internet and your server, between an authenticated user
and an admin, between your code and a third-party API, between a
process and the file it writes to. Every flow that crosses a boundary
is a place STRIDE applies.

Template: [`../templates/dfd-mermaid.md`](../templates/dfd-mermaid.md)

## Step 3 — List assets, attackers, and assumptions (10%)

**Assets** are what an attacker wants, or what breaks if it is
damaged: secrets, PII, money movement, data integrity, availability,
the audit trail itself. List them explicitly, with one line each on
why they matter. If you cannot name the assets, your STRIDE table
will be a list of generic threats with no anchor. Classify each
asset — Restricted, Confidential, Internal, or Public — and map
where it legitimately lives, using
[`data-classification.md`](data-classification.md). The
data-centric pass from NIST SP 800-154 catches the data type that
only exists in one flow, which a component-level model misses.

**Attackers** are who wants the assets. Write one row per persona
— capabilities, motivation, and what stops them — using
[`../templates/attackers-and-abuse-cases.md`](../templates/attackers-and-abuse-cases.md).
A STRIDE row that cannot name one of these personas is vague.
Abuse cases ("As a malicious data source, I want to plant
instructions in a file the agent reads, so that…") catch what
STRIDE misses: valid workflows performed out of order, repeatedly,
or for an unintended outcome.

**Assumptions** are what you are *not* defending against, stated
out loud: "the operator's laptop is trusted", "the model itself is
out of scope", "the network between these two services is trusted".
An unstated assumption is a threat you have silently accepted.
Write them down so a reviewer can challenge them. The strongest
threat models are the ones whose assumptions are the most honest.

## Step 4 — STRIDE, per element (50%)

For each component and each data flow, ask the six STRIDE questions.
STRIDE was created at Microsoft, and the Microsoft Threat Modeling
Tool applies it per element — but not all six letters apply to
every kind of element. Applying all six everywhere is slow and
produces noise; use the applicability table and spend the time on
flows that cross trust boundaries and the processes that receive
them.

| DFD element | Apply | Why |
|-------------|-------|-----|
| **External entity** (user, agent, partner, provider) | S, R | It can claim an identity, and it can deny an action. It cannot be tampered with by you — it is outside your control. |
| **Process** (your code) | All six | Code can be spoofed, modified, repudiated, leaked, exhausted, and escalated. |
| **Data store** (DB, file, log, cache) | T, R, I, D | Stored data can be modified, read, or made unavailable; a log store also carries repudiation. |
| **Data flow** (in transit) | T, I, D | Data in transit can be modified, read, or blocked. It cannot claim an identity or deny an action — those belong to the entities at either end. |
| **Trust-boundary crossing** | All six | The highest-yield place in the model. Every crossing deserves the full six. |

*Adapted from Microsoft's threats-affecting-elements matrix: R is added for log stores (a log's repudiation value is not in Microsoft's matrix), and the trust-boundary row is not a Microsoft element type — it is this template's rule that every boundary crossing deserves the full six.*

| Letter | Question to ask | Property violated | Typical mitigations |
|--------|-----------------|-------------------|---------------------|
| **S**poofing | Can an attacker pretend to be someone / something else? | Authentication | Authentication, signed tokens, mutual TLS, key hygiene |
| **T**ampering | Can data or code be modified in transit or at rest? | Integrity | Integrity checks, signing, validation, least privilege on writes |
| **R**epudiation | Can an actor deny doing something, or can evidence be destroyed? | Non-repudiation | Audit logs, tamper-evident logging, non-repudiation |
| **I**nformation disclosure | Can data leak to someone who should not see it? | Confidentiality | Encryption, redaction, access control, output scanning |
| **D**enial of service | Can the system be made unavailable or exhausted? | Availability | Rate limits, timeouts, size caps, quotas, graceful degradation |
| **E**levation of privilege | Can a low-privilege actor gain higher privilege? | Authorisation | Least privilege, allowlists, input validation, sandboxing |

Rules that keep the table useful:

1. **One threat per row, one component per row.** A row that says
   "spoofing / tampering / injection on the API" is three rows
   hiding in one.
2. **Name the attacker and the path.** "An attacker with a stolen
   agent key calls the admin endpoint" is a threat. "Auth bypass"
   is a topic. Name one of your attacker personas.
3. **Rate impact and likelihood separately.** A high-impact,
   low-likelihood threat is not the same as a medium-impact,
   high-likelihood one, and they need different responses.
   See [`risk-rating-guide.md`](risk-rating-guide.md).
4. **Label mitigation status honestly:** Implemented (in code, name
   the file), Partial (exists, with a known gap), or Proposed
   (not built). A proposed mitigation listed as implemented is the
   fastest way to lose trust in a review.
5. **End every row with residual risk.** A mitigation does not make
   a threat disappear; it lowers it. Say what is left.
6. **Give every mitigation a verification.** A test, an eval run,
   a code-review check — something that fails if the mitigation is
   removed. A mitigation with no verification is a claim. See
   [`review-and-validation.md`](review-and-validation.md).
7. **Decide a response, not just a mitigation.** For each threat:
   **Mitigate** (add a control), **Eliminate** (remove the feature
   or flow that causes it — the best answer when it is available,
   because a credential that never exists cannot leak),
   **Transfer** (a platform, provider, or insurer carries it —
   document who owns the remaining controls), or **Accept** (with
   a named owner, a reason, and a date to look at it again).
   Every threat gets one of the four; a threat with no response is
   an open item.

Template: [`../templates/stride-table.md`](../templates/stride-table.md) (use either the full 10-column single table, or the compact 7-column STRIDE table paired with a dedicated Verification & Launch-Readiness table as in `examples/` to avoid horizontal scrolling in Markdown).

### Choosing a technique

STRIDE is the default for a technical design. OWASP's cheat sheet
says to start there and select another technique when the scope
requires a different view — do not add techniques to look
comprehensive. State why each one fits.

| When the team needs to analyse | Consider | How to use it |
|---|---|---|
| Security threats in a technical design | **STRIDE** | The six categories, per element, as above. |
| A high-value attacker goal, or a multi-step attack | **Attack trees** | Start with the goal and decompose the alternative or required paths to reach it. Use it on the crown-jewel asset, not on every threat. |
| Abuse of a valid workflow or business rule | **Abuse cases** | Valid actions performed out of order, repeatedly, concurrently, or for an unintended outcome. See the attackers template. |
| Privacy properties and harms | **LINDDUN** | Linking, Identifying, Non-repudiation, Detecting, Data disclosure, Unawareness, Non-compliance. Use it when personal data is involved; STRIDE does not cover privacy fully. |
| Threats with business impact | **PASTA** | Connects business objectives and technical requirements to application threats. Use it when the model must justify spend. |
| How a realised attack would unfold | **MITRE ATT&CK** | Map a threat to the techniques an adversary would use to realise it. ATT&CK describes realised adversary behaviour, so map the top threats, not every row — and for LLM-specific threats use **MITRE ATLAS**, ATT&CK's AI counterpart. |

## Step 5 — Rank, then propose (15%)

Pick the top 3–5 risks by residual risk, not by raw impact. The
risks that survive your mitigations are the ones that matter. For
each, propose one concrete mitigation, in priority order, with the
threat ID it closes, the response (Mitigate / Eliminate / Transfer /
Accept), and how the mitigation will be verified. "Improve security"
is not a mitigation. "Hash-chain the audit log so tampering is
detectable, verified by a test that tampers with an entry and
expects detection" is. Turn agreed mitigations into actionable
requirements — ideally backlog items in the team's own tracker,
linked to the threat — not a paragraph in a document.

## Step 6 — Write down what you got wrong, then validate (10%)

After a second pass, write a short section on the first-pass
judgments that did not survive: the control you overrated, the
threat you ranked too low, or the assumption that turned out false.
Re-examining the initial model catches blind spots that a first-pass
threat list misses.

Then run the validation checklist in
[`review-and-validation.md`](review-and-validation.md) — DFD
matches the built system, every threat has a response, every
mitigation has a verification, a second person has read it, the top
risks have been tested. That is question 4, and a model is not done
until it is answered.

## Files in this template

| File | What it is |
|------|-----------|
| `guides/method.md` | This file — the method |
| `guides/risk-rating-guide.md` | Impact × likelihood definitions and the risk matrix |
| `guides/data-classification.md` | Data classes, authorized locations, CIA objectives (NIST SP 800-154) |
| `guides/review-and-validation.md` | Question 4: validation checklist, verification methods, sign-off, freshness |
| `guides/llm-agent-checklist.md` | Agentic AI threat modeling guide & checklist (OWASP LLM/Agentic Top 10 + MITRE ATLAS) |
| `examples/file-sharing-service.md` | A complete mini threat model of a generic system, worked end to end |
| `examples/doorkeeper-threat-model.md` | A full threat model of a real project, worked end to end |
| `examples/traceability/doorkeeper.json` | Machine-readable threat-to-test traceability manifest for Doorkeeper |
| `examples/beyond-corp.md` | Zero-trust enterprise access worked example (Access Proxy & device trust) |
| `examples/online-banking-service.md` | Digital banking & funds transfer worked example |
| `examples/healthcare-patient-portal.md` | Healthcare patient portal & EHR worked example |
| `examples/images/` | Custom SVG data flow diagrams for the worked examples |
| `templates/dfd-mermaid.md` | Blank DFD template (Mermaid) |
| `templates/stride-table.md` | Blank STRIDE table template |
| `templates/attackers-and-abuse-cases.md` | Attacker personas and abuse-case template |
| `templates/risk-register.md` | Blank risk register — tracking threats after the model is done |
| `templates/traceability-matrix.md` | Threat-to-test traceability matrix & JSON manifest template |
| `scripts/validate_models.py` | Zero-dependency validator for links, SVGs, STRIDE tables, and traceability |

## A worked example first

If you are short on time, read
[`../examples/file-sharing-service.md`](../examples/file-sharing-service.md) before the rest. It models
a tiny generic system — a personal file-sharing service — in one page
of diagram, one STRIDE table, and one ranked list. Copy its shape,
not its threats.

## What this template is not

- **Not a compliance framework.** It does not map to a standard, and
  it does not produce a certification artefact. It produces a
  reasoned model a human can challenge.
- **Not a scanner.** It will not find vulnerabilities in code. Pair
  it with code review, testing, and an eval suite.
- **Not a substitute for knowing the system.** A threat model built
  from a README, without reading the code, is a guess with a table
  around it. Read the code first.

## Appendix: Using this method in a design interview

1. Draw the DFD on the whiteboard first. Say the trust boundaries
   out loud as you draw them.
2. Name the assets and assumptions before the threats. It buys you
   credibility for everything after.
3. Do STRIDE per component, out loud, one letter at a time. Do not
   try to be exhaustive — be *anchored*: every threat tied to a
   flow, an attacker, and an asset.
4. When you finish, name the top risk and the residual risk. Then
   name one thing you would change on a second pass. That is the
   answer to the question they are actually asking, which is not
   "can you list threats" but "can you reason about risk".
