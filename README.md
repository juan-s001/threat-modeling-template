# Threat Modeling Template

A reusable threat-modeling template with no external dependencies: a six-step method, blank templates, a risk-rating guide, and five worked examples (with visual SVG DFDs and editable Mermaid sources). Designed for practical design reviews when you need a structured model quickly.

## The frame: four questions

Most threat-modeling methods organize around the same four questions from Adam Shostack's *Threat Modeling: Designing for Security* (shared by Microsoft SDL, OWASP, Google's threat-modeling practice, and the Threat Modeling Manifesto):

1. **What are we working on?** Draw the system.
2. **What can go wrong?** Enumerate threats against that drawing.
3. **What are we going to do about it?** Decide a response for each threat: mitigate, eliminate, transfer, or accept.
4. **Did we do a good enough job?** Validate the model and mitigations with a second reader and a verification method for each control.

## The method, in six steps

1. **Scope:** define what you are modeling and what is out of scope. Too broad and the model stalls; too narrow and it misses the real risk.
2. **Draw the system:** build a data flow diagram (DFD) with trust boundaries. Every threat should anchor to a data flow.
3. **List assets, attackers, and assumptions:** classify assets by data class, name concrete attacker personas, and state what you are not defending against.
4. **STRIDE, per element:** for each component and data flow, walk through applicable STRIDE categories (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege). Record one threat per row with attacker, path, separate impact and likelihood ratings, mitigation status (Implemented / Partial / Proposed), verification method, and residual risk.
5. **Rank, then propose:** select the top 3–5 risks by residual risk and propose one concrete mitigation per risk in priority order.
6. **Review assumptions, then validate:** note any first-pass judgments that changed on a second look, then run the validation checklist (DFD matches the built system, every threat has a response, every mitigation has a verification, and a second reviewer has checked it).

The full method, with rules that keep the table useful, is in
[`guides/method.md`](guides/method.md).

## What's inside

| File | What it is |
|------|-----------|
| `guides/method.md` | The method, in full |
| `guides/risk-rating-guide.md` | Impact × likelihood definitions and the risk matrix |
| `guides/data-classification.md` | Data classes, authorized locations, CIA objectives (NIST SP 800-154) |
| `guides/review-and-validation.md` | Question 4: validation checklist, verification methods, sign-off, freshness |
| `guides/llm-agent-checklist.md` | Agentic AI threat modeling guide & checklist (OWASP LLM/Agentic Top 10 + MITRE ATLAS) |
| `templates/dfd-mermaid.md` | Blank DFD template (Mermaid) |
| `templates/stride-table.md` | Blank STRIDE table template |
| `templates/attackers-and-abuse-cases.md` | Attacker personas and abuse-case template |
| `templates/risk-register.md` | Blank risk register — tracking threats after the model is done |
| `templates/traceability-matrix.md` | Threat-to-test traceability matrix & JSON manifest template |
| `examples/file-sharing-service.md` | A complete mini threat model of a generic system, worked end to end |
| `examples/doorkeeper-threat-model.md` | A full threat model of a real project — Doorkeeper, a policy gateway for AI agent tool use |
| `examples/traceability/doorkeeper.json` | Machine-readable threat-to-test traceability manifest for all 29 Doorkeeper threats |
| `examples/beyond-corp.md` | Zero-trust enterprise access (Access Proxy, device trust tier, mTLS, FIDO2) |
| `examples/online-banking-service.md` | Digital banking & funds transfer service (fraud scoring, double-entry ledger, payment rails) |
| `examples/healthcare-patient-portal.md` | Integrated healthcare patient portal & EHR service (PHI, Break-the-Glass, FHIR/HL7) |
| `examples/images/` | Custom SVG data flow diagrams embedded in each worked example |
| `scripts/validate_models.py` | Zero-dependency validator for links, SVG safety, STRIDE integrity, and traceability coverage |

## Worked examples

Start with [`examples/file-sharing-service.md`](examples/file-sharing-service.md)
if you are short on time: one page of diagram, one STRIDE table, one
ranked list. Copy its shape, not its threats.

For domain-specific reference models across security, finance, and healthcare:

- [`examples/beyond-corp.md`](examples/beyond-corp.md) — zero-trust enterprise
  access (Access Proxy, device trust inference, direct-to-origin bypass, and
  compromised-endpoint residual risk).
- [`examples/online-banking-service.md`](examples/online-banking-service.md) —
  online banking and funds transfers (double-spend race conditions, WYSIWYS
  transaction signing, dual-control wire overrides, and authorized push payment
  fraud).
- [`examples/healthcare-patient-portal.md`](examples/healthcare-patient-portal.md) —
  patient portal and EHR service (clinical integrity & availability as
  patient-safety risks, Break-the-Glass auditing, proxy/adolescent consent, and
  portal tracker PHI leakage).

Then read [`examples/doorkeeper-threat-model.md`](examples/doorkeeper-threat-model.md):
a real system, modeled from its code: 29 STRIDE threats, ranked top
risks, 9 proposed mitigations, and a second-pass review section with
7 corrections. Doorkeeper itself is at
[github.com/juan-s001/Doorkeeper](https://github.com/juan-s001/Doorkeeper).

## How to use it

1. Copy `templates/` into your project.
2. Draw the DFD first and mark trust boundaries explicitly.
3. Name assets, attackers, and assumptions before listing threats. Classify the assets and name concrete personas.
4. Run STRIDE per component, one letter at a time. Tie each threat to a flow, an attacker, and an asset.
5. Finish by naming the top residual risks, mapping threats to executable tests (`templates/traceability-matrix.md`), and noting anything you would revise on a second pass.

## Automated validation

Run the zero-dependency validator locally (also enforced via GitHub Actions in `.github/workflows/validate.yml`):

```sh
python3 scripts/validate_models.py
```

To also cross-check every `tests/test_*.py::...` reference in `examples/traceability/doorkeeper.json` against a local checkout of Doorkeeper:

```sh
python3 scripts/validate_models.py --doorkeeper-path ../Doorkeeper
```

## What this template is not

- **Not a compliance framework.** It does not map to a standard or produce a certification artifact. It produces a reasoned model a reviewer can challenge.
- **Not a scanner.** It does not find vulnerabilities in code. Pair it with code review, testing, and an eval suite.
- **Not a substitute for knowing the system.** Read the code before modeling; a model built only from a README misses implementation-level trust boundaries.

## Attribution

Nothing here is copied verbatim from these sources; the ideas are paraphrased and adapted into this template:

| Idea | Source |
|------|--------|
| The Four Questions — what are we working on, what can go wrong, what are we going to do about it, did we do a good enough job | Adam Shostack, *Threat Modeling: Designing for Security*; Shostack's [Four Question Framework (PDF, 2024)](https://adam.shostack.org/files/papers/The_Four_Question_Framework.pdf); the [Threat Modeling Manifesto](https://www.threatmodelingmanifesto.org/) |
| STRIDE per element, and which letters apply to which DFD element; the Validate step | Microsoft SDL and the [Microsoft Threat Modeling Tool](https://learn.microsoft.com/en-gb/training/modules/design-solutions-secure-applications/4-evaluate-application-threats-threat-modeling) |
| Threat responses — mitigate, eliminate, transfer, accept — and the review checklist | [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html); [OWASP Threat Dragon](https://owasp.org/projects/threat-dragon) for the diagram-plus-threats tooling model |
| Scoping discipline, threat libraries, using models to drive detection and red-team work, keeping models fresh | Google, ["How Google Does It: Threat modeling, from basics to AI" (2025)](https://cloud.google.com/transform/how-google-does-it-threat-modeling-from-basics-to-ai) |
| Data-centric view: classify data, map authorized locations, state CIA objectives | NIST SP 800-154, *Guide to Data-Centric System Threat Modeling* |
| Mapping top threats to realized adversary behavior | [MITRE ATT&CK](https://attack.mitre.org/) for infrastructure threats; [MITRE ATLAS](https://atlas.mitre.org/) for AI/LLM threats |
| Misuse and abuse cases as a technique alongside STRIDE | OWASP Threat Modeling Cheat Sheet |

## License

MIT — see [LICENSE](LICENSE).
