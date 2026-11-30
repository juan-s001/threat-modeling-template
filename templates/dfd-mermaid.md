# DFD Template (Mermaid)

Copy this into your threat model and replace the placeholders.
Keep trust boundaries as subgraphs — every flow that crosses a
subgraph edge is a place STRIDE applies.

## Model header

| Field | Value |
|-------|-------|
| System / version | |
| Scope (in / out) | |
| Owner / reviewer | |
| Date | |

```mermaid
flowchart LR
    subgraph ClientZone["CLIENT — authenticated, but its inputs are untrusted"]
        User["User / agent"]
    end

    subgraph System["TRUST BOUNDARY: Your system (trusted)"]
        API["API / gateway"]
        Logic["Business logic"]
        Store["Policy / config store"]
    end

    subgraph Untrusted["UNTRUSTED — attacker-controlled data can appear here"]
        Ext["External service / data source"]
    end

    subgraph OperatorZone["OPERATOR — trusted, human"]
        Admin["Admin / operator"]
    end

    subgraph AuditZone["AUDIT"]
        Audit["Audit log"]
    end

    User -->|1. request| API
    API -->|2. validated request| Logic
    Logic -->|3. read| Ext
    Ext -->|4. raw data| Logic
    Logic -->|5. response| User
    Logic -->|every decision| Audit
    Admin -->|manage| Store
```

## Data-flow table

Number the flows in the diagram, then list them:

| # | Flow | Direction | Trust crossing |
|---|------|-----------|----------------|
| 1 | | | |
| 2 | | | |
| 3 | | | |

## Assets

Classify each asset (Restricted / Confidential / Internal /
Public) and note where it legitimately lives — see
`../guides/data-classification.md`. The class decides how much
of the STRIDE table the asset deserves.

| Asset | Data class | Why it matters |
|-------|------------|----------------|
| | | |

## Attackers

Name the personas before the threats — see
`attackers-and-abuse-cases.md`. A threat that cannot name one of
these personas is vague.

| Persona | Capabilities | Motivation |
|---------|-------------|------------|
| | | |

## Assumptions

- 
- 
