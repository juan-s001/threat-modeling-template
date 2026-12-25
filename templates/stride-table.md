# STRIDE Table Template

One threat per row, one component or data flow per row. Copy a
table per STRIDE letter, or use a single table with a Letter
column — either is fine, as long as every row names the attacker,
the path, and the asset.

## Model header

Fill this in before the threats. It is the scope (Step 1) and the
sign-off (question 4) in one place.

| Field | Value |
|-------|-------|
| System / version | |
| Scope (in / out) | |
| Owner | |
| Reviewer | |
| Date | |
| Version | |

## Rating scale

Impact and Likelihood: **H**igh / **M**edium / **L**ow, using the
definitions in `../guides/risk-rating-guide.md`. Mitigation status:
**Implemented** (in code — name the file), **Partial** (exists,
with a known gap), or **Proposed** (not built).

**Response** (one per threat): **Mitigate**, **Eliminate** (remove
the feature or flow), **Transfer** (a platform or provider carries
it — name who owns the remaining controls), or **Accept** (named
owner, reason, review-by date).

**Verification** (one per mitigation): the test, eval run, code
review, or config assertion that fails if the mitigation is
removed. See `../guides/review-and-validation.md`. A mitigation
with no verification is a claim.

**Layout note:** The tables below show the full 10-column form
(`Element`, `Response`, and `Verification` inline). For long Markdown
documents where 10 columns scroll horizontally, you can use the compact
7-column STRIDE table (omitting `Element`, `Response`, `Verification`) and
capture `Response`, `Blast radius`, `Owner`, and `Verification` in a
companion Verification & Launch-Readiness table — as done in `../examples/`.

## Which letters apply where

Do not apply all six letters to everything — use the applicability
table in `../guides/method.md`: external entity S, R; process all
six; data store T, R, I, D; data flow T, I, D; trust-boundary
crossings all six.

## Spoofing

| ID | Element | Threat | Attacker / path | Impact | Likelihood | Mitigation | Response | Verification | Residual |
|----|---------|--------|-----------------|--------|------------|------------|----------|--------------|----------|
| S-01 | | | | | | | | | |

## Tampering

| ID | Element | Threat | Attacker / path | Impact | Likelihood | Mitigation | Response | Verification | Residual |
|----|---------|--------|-----------------|--------|------------|------------|----------|--------------|----------|
| T-01 | | | | | | | | | |

## Repudiation

| ID | Element | Threat | Attacker / path | Impact | Likelihood | Mitigation | Response | Verification | Residual |
|----|---------|--------|-----------------|--------|------------|------------|----------|--------------|----------|
| R-01 | | | | | | | | | |

## Information disclosure

| ID | Element | Threat | Attacker / path | Impact | Likelihood | Mitigation | Response | Verification | Residual |
|----|---------|--------|-----------------|--------|------------|------------|----------|--------------|----------|
| I-01 | | | | | | | | | |

## Denial of service

| ID | Element | Threat | Attacker / path | Impact | Likelihood | Mitigation | Response | Verification | Residual |
|----|---------|--------|-----------------|--------|------------|------------|----------|--------------|----------|
| D-01 | | | | | | | | | |

## Elevation of privilege

| ID | Element | Threat | Attacker / path | Impact | Likelihood | Mitigation | Response | Verification | Residual |
|----|---------|--------|-----------------|--------|------------|------------|----------|--------------|----------|
| E-01 | | | | | | | | | |

## Top risks (ranked by residual risk)

1. 
2. 
3. 

## What I got wrong the first time

- 
- 

## Sign-off

| Field | Value |
|-------|-------|
| Model owner | |
| Reviewer | |
| Date | |
| Accepted risks (ID, owner, reason, review-by date) | |
| Known gaps in this review | |
