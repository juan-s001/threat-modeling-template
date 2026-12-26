# Threat-to-Test Traceability Matrix Template

A threat model becomes an engineering contract when every threat ID links to:
1. the code or configuration that mitigates it,
2. the automated test or eval scenario that proves the control works, and
3. an honest coverage status (`verified`, `partial`, or `gap`).

Store the machine-readable manifest alongside your model (for example,
`examples/traceability/<system>.json`) so CI can validate that every threat ID
exists, calculate real verification coverage, and fail if a referenced test is
deleted.

## 1. Human-readable summary table

| Global ID | Threat ID | Threat | Mitigation status | Code / control | Executable test / eval | Coverage |
|-----------|-----------|--------|-------------------|----------------|------------------------|----------|
| `SYS-S-01` | `S-01` | Short threat title | Implemented / Partial / Proposed | `path/to/file.py` | `tests/test_auth.py::TestAuth.test_expired_token_blocks` | `verified` / `partial` / `gap` |
| `SYS-T-01` | `T-01` | Short threat title | Proposed | — | *(none — tracked in issue #123)* | `gap` |

## 2. Coverage status definitions

| Status | Meaning |
|--------|---------|
| `verified` | Control is implemented in code **and** at least one automated test or adversarial eval fails if the control is removed. |
| `partial` | A test or eval covers part of the threat (e.g., happy path or regex layer), but a documented gap remains unverified or unbuilt. |
| `gap` | Mitigation is proposed, host/deployment-only, or has no automated verification yet. |

## 3. Machine-readable JSON schema (`traceability/<system>.json`)

```json
{
  "system": "System Name",
  "threat_model": "examples/system-threat-model.md",
  "target_repo": "https://github.com/org/repo",
  "id_prefix": "SYS",
  "threats": [
    {
      "global_id": "SYS-S-01",
      "threat_id": "S-01",
      "title": "Short threat title",
      "mitigation_status": "implemented",
      "coverage": "verified",
      "direct_threat_test": true,
      "code_refs": ["src/auth.py"],
      "test_refs": [
        "tests/test_auth.py::TestAuth.test_expired_token_blocks"
      ],
      "expected_result": "Expired token is rejected with 401 and audited.",
      "notes": ""
    }
  ]
}
```

## 4. Computing real verification coverage

Track coverage honestly — never inflate it by marking `Proposed` controls as
`verified`:

- **Verified coverage** = `count(coverage == "verified") / total_threats`
- **Partial coverage** = `count(coverage == "partial") / total_threats`
- **Open verification gaps** = `count(coverage == "gap") / total_threats`

Run `python3 scripts/validate_models.py` (optionally with
`--doorkeeper-path /path/to/repo`) to check **reference integrity** (that
every referenced test function exists). Pair that with running the target
repo's actual test/eval suite (`pytest`, `unittest`, adversarial evals) to
prove **runtime enforcement**. Set `direct_threat_test: true` only when at
least one linked test directly exercises the attack or negative boundary
(not merely a happy-path smoke test).
