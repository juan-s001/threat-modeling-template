# Risk Register Template

A threat model is a snapshot; a risk register is what keeps it alive.
Copy this table when the STRIDE table is done, and carry the top risks
forward — one row per risk, reviewed whenever the system or the threat
landscape changes.

## Rating scale

Impact and Likelihood: **H**igh / **M**edium / **L**ow, using the
definitions in [`../guides/risk-rating-guide.md`](../guides/risk-rating-guide.md).
Status: **Open** (no mitigation yet), **Mitigating** (a fix is in
progress), **Accepted** (residual risk consciously accepted — write
down who accepted it and why), **Closed** (mitigation verified in
code, residual re-rated). A risk is not closed because a mitigation
was proposed; it is closed when the mitigation is built and the
residual risk has been re-rated.

| ID | Threat (STRIDE ref) | Asset | Impact | Likelihood | Risk | Response | Mitigation | Verification | Owner | Status | Residual risk | Notes |
|----|---------------------|-------|--------|------------|------|----------|------------|--------------|-------|--------|---------------|-------|
| R-01 | | | | | | | | | | Open | | |
| R-02 | | | | | | | | | | Open | | |
| R-03 | | | | | | | | | | Open | | |

## Rules

1. **One risk per row, tied to a STRIDE ID.** If a row has no STRIDE
   reference, it did not come from the model — say where it came from.
2. **Every row has a Response** — Mitigate, Eliminate, Transfer, or
   Accept — and a **Verification** for every mitigation. A row with
   a mitigation and no verification is a claim, not a closed risk.
3. **Rank by residual risk, not by raw risk.** The rows at the top are
   what gets fixed next.
4. **Accepted risks need a name and a reason.** "Accepted" with no
   owner and no reason is just an ignored risk.
5. **Re-rate on change.** A new feature, a new dependency, or a new
   eval number can move a residual risk up or down — update the row
   and the date, don't rewrite history.
6. **Review cadence:** re-read the register whenever the system ships
   a material change, and at least once per quarter. A register nobody
   re-reads is a document, not a control.
