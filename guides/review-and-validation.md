# Review and Validation — "Did We Do a Good Enough Job?"

This is Shostack's fourth question, and the one most threat models
skip. A model that is never reviewed rots: the code moves on, the
model stays behind, and the next person to read it trusts a picture
of a system that no longer exists. Google's threat-modeling team
puts it bluntly: threat models are wasted if they don't actually
make systems more secure, and the way they keep models alive is
incremental updates driven by feedback loops in design review —
partner teams build the model as they design, security reviews it
afterwards.

## The validation checklist

Run this before you call a model done. Every item is a yes/no;
a "no" is a named gap, not a failure — write it down.

1. **Does the DFD match the system as built?** Read the code, or
   run the system. A diagram drawn from a README is a guess.
   (OWASP's review checklist asks this first.)
2. **Does every threat have a response?** Mitigate, Eliminate,
   Transfer, or Accept — one of the four, with an owner. A threat
   with no response is an open item, not a modelled risk.
3. **Does every mitigation have a verification?** A test, an eval
   run, a code-review check, a config assertion — something that
   fails if the mitigation is removed. A mitigation with no
   verification is a claim. See "Verification methods" below.
4. **Did a second person read it?** Peer review is the cheapest
   validation there is. A reviewer who finds a threat you missed
   is the model working, not the model failing.
5. **Were the top risks tested, not just listed?** Google uses
   threat models to inform detection and red-team work:
   take the highest-impact threat and try to realise it. If the
   exercise succeeds, the model was right and the mitigation was
   wrong — that is useful information.
6. **Does the model still match the code?** Re-check after every
   material change: a new tool, a new data store, a new trust
   boundary, a new dependency. Microsoft's fourth step is
   "Validate" for exactly this reason — mitigations are verified
   against the implementation, not the design doc.

## Verification methods

Pick one per mitigation. "Verified" means the check exists and
passes today; "Proposed" means the check is the plan.

| Method | What it proves | Example |
|--------|---------------|---------|
| **Unit / integration test** | The control behaves as specified, including on hostile input | Path-traversal test with `../`, double-encoded `..`, symlinks |
| **Eval suite** | The detector blocks attacks and allows benign cases, measured | Scanner eval: core and hard corpora, FP and FN rates reported |
| **Code review** | The control is in the right place and cannot be bypassed by ordering | Output scan runs after execution, before the agent sees the result |
| **Config assertion** | A deployment setting cannot silently drift | Startup check that admin is disabled on non-loopback without a key |
| **Manual / red-team exercise** | The top threat can or cannot be realised end to end | Attempt the confused-deputy read of a sensitive in-sandbox file |
| **Log / detection check** | The control's failures are visible | Tamper with a test audit entry and confirm the gap is detected |

A mitigation verified by a test that would pass whether or not the
control exists is not verified. The test must fail if the control
is removed — that is the whole test.

## Sign-off

Copy this block into the model when it is reviewed. Accepted risks
need a name, a reason, and a date to look at them again — "Accepted"
with no owner is an ignored risk.

| Field | Value |
|-------|-------|
| Model owner | |
| Reviewer | |
| Date | |
| Version | |
| Scope | |
| Accepted risks (ID, owner, reason, review-by date) | |
| Known gaps in this review | |

## Freshness

- **On change:** re-read the model whenever the system ships a
  material change — a new feature, a new dependency, a new data
  flow, a new trust boundary.
- **On schedule:** at least once per quarter, even with no changes.
  Threats move; a detector's miss rate from six months ago is not
  today's number.
- **On incident:** after any incident or pentest finding, check
  whether the model predicted it. If it did and the mitigation
  failed, the mitigation was wrong. If it didn't, the model was
  incomplete. Both outcomes go in the "what I got wrong" section.
