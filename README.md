# Threat Modeling Template

A small, reusable threat-modeling template. No dependencies, no account,
no framework to install — a method, blank templates, a risk-rating
guide, and two worked examples. Built for the situation every security
engineer actually faces: "threat model this system", thirty minutes,
a whiteboard, and no prior notes.

## The frame: four questions

Every serious threat-modeling method organises itself around the
same four questions, from Adam Shostack's *Threat Modeling:
Designing for Security* — the frame Microsoft's SDL, OWASP's cheat
sheet, Google's threat-modeling practice, and the Threat Modeling
Manifesto all share:

1. **What are we working on?** — Draw the system.
2. **What can go wrong?** — Enumerate threats against that drawing.
3. **What are we going to do about it?** — Decide a response for
   each threat: mitigate, eliminate, transfer, or accept.
4. **Did we do a good enough job?** — Validate the model and the
   mitigations, with a second reader and a test for every control.

## The method, in six steps

1. **Scope** — what you are modelling, and what you are explicitly
   not. Too large a scope drags on without yielding results; too
   small and it does not cover enough to matter.
2. **Draw the system** — a data flow diagram (DFD) with trust
   boundaries. A threat without a data flow is a guess.
3. **List assets, attackers, and assumptions** — what an attacker
   wants, who the attacker is, and what you are explicitly *not*
   defending against. Assets are classified by data class; attackers
   are named personas, not "an attacker".
4. **STRIDE, per element** — for each component and data flow, ask
   the six questions (Spoofing, Tampering, Repudiation, Information
   disclosure, Denial of service, Elevation of privilege), using
   the per-element applicability table — not all six letters apply
   to every kind of element. One threat per row; name the attacker
   and the path; rate impact and likelihood separately; label
   mitigation status honestly (Implemented / Partial / Proposed);
   give every mitigation a verification; end every row with
   residual risk.
5. **Rank, then propose** — top 3–5 risks by *residual* risk, one
   concrete mitigation each, in priority order.
6. **Write down what you got wrong, then validate** — the
   first-pass judgements that did not survive a second look, plus
   the validation checklist: DFD matches the built system, every
   threat has a response, every mitigation has a verification, a
   second person has read it. This is the section interviewers
   remember; judgement is what threat modeling actually tests.

The full method, with rules that keep the table useful, is in
[`guides/method.md`](guides/method.md).

## What's inside

| File | What it is |
|------|-----------|
| `guides/method.md` | The method, in full |
| `guides/risk-rating-guide.md` | Impact × likelihood definitions and the risk matrix |
| `guides/data-classification.md` | Data classes, authorised locations, CIA objectives (NIST SP 800-154) |
| `guides/review-and-validation.md` | Question 4: validation checklist, verification methods, sign-off, freshness |
| `guides/llm-agent-checklist.md` | Checklist specific to LLM-agent systems |
| `templates/dfd-mermaid.md` | Blank DFD template (Mermaid) |
| `templates/stride-table.md` | Blank STRIDE table template |
| `templates/attackers-and-abuse-cases.md` | Attacker personas and abuse-case template |
| `templates/risk-register.md` | Blank risk register — tracking threats after the model is done |
| `examples/file-sharing-service.md` | A complete mini threat model of a generic system, worked end to end |
| `examples/callscreen-threat-model.md` | A full threat model of a real project — CallScreen, a policy gateway for AI agent tool use |

## Worked examples

Start with [`examples/file-sharing-service.md`](examples/file-sharing-service.md)
if you are short on time: one page of diagram, one STRIDE table, one
ranked list. Copy its shape, not its threats.

Then read [`examples/callscreen-threat-model.md`](examples/callscreen-threat-model.md):
a real system, modelled from its code — 29 STRIDE threats, ranked top
risks, 9 proposed mitigations, and a "what I got wrong the first time"
section with 7 corrections. CallScreen itself is at
[github.com/Juan-Smith000/CallScreen](https://github.com/Juan-Smith000/CallScreen).

## How to use it

1. Copy `templates/` into your project (or your interview notes).
2. Draw the DFD first. Say the trust boundaries out loud as you draw them.
3. Name assets, attackers, and assumptions before the threats — it buys credibility
   for everything after. Classify the assets; name the personas.
4. Do STRIDE per component, out loud, one letter at a time. Be anchored,
   not exhaustive: every threat tied to a flow, an attacker, and an asset.
5. When you finish, name the top risk and the residual risk. Then name
   one thing you would change on a second pass.

## What this template is not

- **Not a compliance framework.** It does not map to a standard and
  does not produce a certification artefact. It produces a reasoned
  model a human can challenge.
- **Not a scanner.** It will not find vulnerabilities in code. Pair it
  with code review, testing, and an eval suite.
- **Not a substitute for knowing the system.** A threat model built
  from a README, without reading the code, is a guess with a table
  around it. Read the code first.

## Attribution — what this borrows, and from where

Nothing here is copied verbatim from these sources; the ideas are
paraphrased and reworked into this template's own wording. The
debts are real and worth naming:

| Idea | Source |
|------|--------|
| The Four Questions — what are we working on, what can go wrong, what are we going to do about it, did we do a good enough job | Adam Shostack, *Threat Modeling: Designing for Security*; Shostack's [Four Question Framework (PDF, 2024)](https://adam.shostack.org/files/papers/The_Four_Question_Framework.pdf); the [Threat Modeling Manifesto](https://www.threatmodelingmanifesto.org/) |
| STRIDE per element, and which letters apply to which DFD element; the Validate step | Microsoft SDL and the [Microsoft Threat Modeling Tool](https://learn.microsoft.com/en-gb/training/modules/design-solutions-secure-applications/4-evaluate-application-threats-threat-modeling) |
| Threat responses — mitigate, eliminate, transfer, accept — and the review checklist | [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html); [OWASP Threat Dragon](https://owasp.org/projects/threat-dragon) for the diagram-plus-threats tooling model |
| Scoping discipline, threat libraries, using models to drive detection and red-team work, keeping models fresh | Google, ["How Google Does It: Threat modeling, from basics to AI" (2025)](https://cloud.google.com/transform/how-google-does-it-threat-modeling-from-basics-to-ai) |
| Data-centric view — classify the data, map authorised locations, state CIA objectives | NIST SP 800-154, *Guide to Data-Centric System Threat Modeling* |
| Mapping top threats to realised adversary behaviour | [MITRE ATT&CK](https://attack.mitre.org/) for infrastructure threats; [MITRE ATLAS](https://atlas.mitre.org/) for AI/LLM threats |
| Misuse and abuse cases as a technique alongside STRIDE | OWASP Threat Modeling Cheat Sheet |

## License

MIT — see [LICENSE](LICENSE).
