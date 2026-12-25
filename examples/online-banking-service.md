# Worked Example: Online Banking & Funds Transfer Service

A worked threat model for a **digital banking and funds transfer platform**
(retail & commercial web/mobile banking): authenticated customers check
balances, view statements, and initiate ACH, wire, and instant P2P transfers.
Requests pass through an API gateway, step-up MFA, a real-time fraud scoring
engine, a double-entry core ledger, and external clearing/payment rails.

- **System:** Reference Online Banking platform (Web/Mobile client, API
  Gateway, Auth/MFA, Transfer Service, Fraud Engine, Core Ledger, Back-Office
  Ops portal, and Payment Rail integration).
- **Type:** Proactive design review (generic banking reference architecture —
  not tied to any specific financial institution; **Implemented** / **Partial**
  / **Proposed** labels illustrate realistic control maturity).
- **In scope:** Customer authentication & step-up MFA, account/statement APIs,
  transfer initiation & idempotency, fraud scoring, core ledger writes,
  back-office wire overrides, and payment-rail settlement messaging.
- **Out of scope:** Physical branch/ATM hardware, card-present EMV terminals,
  interbank network infrastructure (SWIFT/Fedwire internals), and core
  mainframe OS hardening.

## 1. Data flow diagram

![Online Banking Service Data Flow Diagram](images/online-banking-dfd.svg)

<details>
<summary>Mermaid source (editable text version)</summary>

```mermaid
flowchart LR
    subgraph Untrusted["UNTRUSTED — internet / customer devices"]
        Customer["Customer
(Web / Mobile app)"]
        Attacker["External Attacker
(ATO / credential stuffing / MitB)"]
    end

    subgraph Ops["INTERNAL — BACK-OFFICE OPS"]
        BackOffice["Ops / Wire Officer
(dual-control console)"]
    end

    subgraph Edge["TRUST BOUNDARY: Edge & Auth"]
        Gateway["API Gateway & WAF
(TLS, rate limit, JWT)"]
        Auth["Auth & Step-Up MFA
(FIDO2 / push / SMS)"]
    end

    subgraph Core["TRUST BOUNDARY: Core Banking Services"]
        Transfer["Funds Transfer Service
(idempotency, limits, routing)"]
        Fraud["Real-Time Fraud Engine
(velocity, device, payee risk)"]
    end

    subgraph Data["RESTRICTED DATA & AUDIT"]
        Ledger["Core Ledger DB
(double-entry accounts)"]
        Audit["Immutable Financial Audit
(WORM log + SIEM)"]
    end

    subgraph External["EXTERNAL — PAYMENT RAILS"]
        Rails["Clearing / Payment Rails
(ACH / Wire / Instant)"]
    end

    Customer -->|1. login / balance / transfer| Gateway
    Gateway <-->|2. session + step-up MFA| Auth
    Gateway --> Transfer
    Transfer <-->|3. real-time risk score| Fraud
    Transfer -->|4. debit / credit + idempotency key| Ledger
    Transfer -->|5. signed payment instruction| Rails
    Rails -->|6. settlement status webhook| Transfer
    Transfer -->|7. immutable audit event| Audit
    Attacker -.->|8. credential stuff / hijack| Gateway
    BackOffice -->|9. high-value wire approval| Transfer
```

</details>

## 2. Assets, attackers, and assumptions

### Assets (by data class)

| Asset | Data class | Why it matters |
|-------|-----------|----------------|
| Core Ledger balances & money movement | **Restricted** | Direct financial loss from unauthorized or duplicated transfers |
| Customer PII (SSN, DOB, account/routing numbers, statements) | **Restricted** | Regulatory breach (GLBA/PCI/state laws) and identity theft |
| Customer credentials, session tokens, & MFA seeds | **Restricted** | Account takeover leads directly to irreversible wire/P2P loss |
| Payment-rail signing keys & mTLS certificates | **Restricted** | Compromise enables forged interbank settlement instructions |
| Fraud-scoring rules & velocity thresholds | **Confidential** | Disclosure lets attackers tune transfers just below detection limits |
| Immutable financial audit log | **Confidential** | Legal evidence for Reg E / Reg Z dispute resolution and forensics |

### Attackers

- **Automated ATO / credential-stuffing operator:** replays leaked password
  combos at scale against Flow 1 to hijack accounts and drain balances.
- **Sophisticated fraudster / Man-in-the-Browser (MitB) malware:** waits for
  a legitimate customer login, then alters the payee account number or triggers
  an instant transfer inside the valid session.
- **Authorized Push Payment (APP) scammer:** socially engineers the legitimate
  customer into approving a real transfer (valid auth, valid device, malicious
  beneficiary).
- **Malicious insider (back-office ops):** abuses Flow 9 privileges to raise
  transfer limits or approve a fraudulent high-value wire.

### Assumptions

- TLS 1.3 protects traffic between clients and the API Gateway, and mTLS +
  message signing protect Flow 5/6 to external payment rails.
- External payment rails settle **irreversibly** for wires and instant P2P;
  once Flow 5 leaves the bank, recovery is unlikely.
- Every transfer request must be **atomic and idempotent** in the Core Ledger
  (Flow 4). If that assumption fails, concurrency bugs turn into free money —
  see **T-01** below.

## 3. STRIDE table

> Note: this is a generic reference architecture, so **Implemented** / **Partial** / **Proposed** labels illustrate realistic control maturity rather than a specific bank's code.

### Spoofing

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| S-01 | Account takeover via credential stuffing or SIM-swapped SMS OTP | Automated ATO operator steals login + intercepts SMS OTP on Flow 1 / 2 to initiate a wire | H | H — banking credentials are prime targets | **Partial:** Bot detection, velocity throttling, and SMS/push MFA. **Proposed:** Require phishing-resistant passkeys / FIDO2 or hardware token for new-payee wires; phase out SMS OTP | Medium — SMS fallback still leaves high-value accounts exposed |
| S-02 | Spoofed payment-rail settlement webhook | External attacker posts a forged "settled" callback to Flow 6 to credit an account or clear a hold | H | L | **Implemented:** Dedicated mTLS endpoint with IP allowlist and detached cryptographic signature verification on settlement messages | Low |

### Tampering

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| T-01 | Concurrent double-spend on funds transfer | Attacker (or buggy retry) sends two parallel \$5,000 transfer requests against a \$5,000 balance on Flow 1 → 4 before the first debit commits | H | M | **Implemented:** Client-supplied idempotency key + serializable / `SELECT ... FOR UPDATE` row lock on source account in Core Ledger; negative-balance DB constraint | Low |
| T-02 | Beneficiary account swapped in-flight or via browser malware | MitB malware modifies payee routing/account number after the user clicks "Send" (Flow 1 / 2) | H | M | **Partial:** Out-of-band push notification asks "Approve transfer?". **Proposed:** Transaction signing (WYSIWYS) displaying exact amount + masked payee name + last 4 digits in the authenticator challenge, bound cryptographically to the payload | Medium — generic "Approve?" prompts do not catch swapped payees |

### Repudiation

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| R-01 | Customer disputes an authorized high-value transfer | Customer (or compromised account) denies initiating a wire; bank cannot prove who approved which payee/amount | H | M | **Implemented:** WORM audit log (Flow 7) records user ID, device fingerprint, IP, MFA challenge ID, payee hash, and timestamp. **Proposed:** Store signed WYSIWYS approval receipt per transfer | Low |
| R-02 | Back-office operator hides an unauthorized limit override | Insider raises a customer's daily wire limit via Flow 9 and deletes or alters local ops logs | H | L | **Implemented:** All Flow 9 actions ship directly to a separate WORM audit store inaccessible to ops admins | Low |

### Information disclosure

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| I-01 | Broken Object Level Authorization (BOLA/IDOR) exposes other customers' statements | Authenticated attacker iterates `/api/v1/accounts/{account_id}/statements` on Flow 1 to download another customer's balances and PII | H | M — historically one of the most common API flaws | **Implemented:** Opaque UUID account references + centralized ownership check (`account.owner_id == token.sub`) in Transfer/Account service, enforced on every query | Low |
| I-02 | Account numbers, SSNs, or session tokens leaked in telemetry/logs | Debug logging or APM traces capture request/response bodies from Flow 1 or 4 and ship them to a shared observability cluster | H | M | **Partial:** Log scrubber regexes redact SSNs and card numbers. **Proposed:** Structured allowlist logging (log only explicit non-sensitive fields) + automated CI secret/PII log tests | Medium — regex scrubbers miss newly added fields |

### Denial of service

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| D-01 | Credential stuffing / scraper flood exhausts Core Ledger DB pool | Botnet floods Flow 1 login & balance endpoints, starving legitimate transfers of database connections | H | H | **Implemented:** Edge WAF/bot mitigation, read-replica separation for balance queries, strict per-IP and per-account rate limits, and circuit breakers | Low |
| D-02 | Fraud Engine latency or outage halts all transfers | Flow 3 times out; Transfer Service either blocks all customer payments or fails open and lets fraud through | H | M | **Partial:** Strict 300 ms timeout with fallback rule-based velocity check for low-value transfers (< \$500) and fail-closed hold for high-value wires. **Proposed:** Active-active multi-region Fraud Engine | Medium |

### Elevation of privilege

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| E-01 | Single back-office operator approves fraudulent high-value wire | Compromised ops account uses Flow 9 to bypass fraud holds and release a \$250k wire unilaterally | H | M | **Partial:** Role-based access control restricts wire release to senior ops. **Proposed:** Mandatory dual control (four-eyes maker-checker approval) for any override above \$10k, verified server-side | Medium — RBAC without dual control leaves a single-compromise path |
| E-02 | Abuse of legitimate instant transfer (Authorized Push Payment / mule drain) | Scammer tricks legitimate customer into sending instant P2P/wire to a newly added mule account — passes auth, MFA, and ownership checks (Flow 1 → 5) | H | H — valid workflow abused by design | **Partial:** Fraud Engine (Flow 3) scores new-payee velocity and mule-account graphs; 24-hour cooling-off delay on first-time high-value external payees. **Proposed:** Confirmation of Payee (name-to-account verification) + real-time behavioral scam warnings | High — social engineering inside a legitimate session cannot be fully eliminated by auth |

## 4. Crown-jewel attack tree & blast radius

**Attacker goal:** Exfiltrate irreversible funds over an external payment rail
(wire or instant P2P) before fraud controls or customer disputes can halt
settlement.

```mermaid
flowchart TD
    Goal["GOAL: Irreversible unauthorized money movement\n(Blast radius: up to daily rail cap or ledger solvency)"]
    Goal --> P1["Path 1 (OR): Authorized Push Payment / mule scam\n[ATT&CK T1566 / T1657]"]
    Goal --> P2["Path 2 (OR): ATO + generic MFA / MitB payee swap\n[ATT&CK T1110.004 / T1185]"]
    Goal --> P3["Path 3 (OR): Single-operator back-office override\n[ATT&CK T1078.002]"]
    Goal --> P4["Path 4 (OR): Ledger concurrency double-spend\n[CWE-362]"]

    P1 --> P1A["(AND) Socially engineer customer into adding mule payee"]
    P1 --> P1B["(AND) Evade Flow 3 new-payee velocity & mule-graph score"]

    P2 --> P2A["(AND) Hijack session via credential stuff / SIM swap or MitB"]
    P2 --> P2B["(AND) Trigger generic 'Approve?' push without WYSIWYS payee binding"]

    P3 --> P3A["(AND) Compromise senior ops credential on Flow 9"]
    P3 --> P3B["(AND) Release fraud hold unilaterally (no four-eyes check)"]

    P4 --> P4A["(AND) Send parallel transfer requests with distinct keys"]
    P4 --> P4B["(AND) Exploit missing row lock / serializable isolation on Flow 4"]
```

**Blast-radius sizing:**
- **Paths 1 & 2 (Customer ATO / APP, E-02 / S-01 / T-02):** Bounded per
  account to the customer's available balance and daily external wire/P2P cap
  (e.g., \$25k retail / \$250k commercial), but scales across accounts in a
  coordinated credential-stuffing or scam campaign.
- **Path 3 (Back-office override, E-01):** *High institutional blast radius* —
  a single compromised ops account can release multiple six-figure wires across
  arbitrary customer accounts before end-of-day reconciliation.
- **Path 4 (Ledger double-spend, T-01):** *Systemic / unlimited* — an
  unmitigated concurrency flaw lets an attacker mint arbitrary negative balances
  until the bank's aggregate rail circuit breaker trips.

## 5. Top risks (ranked by residual risk)

1. **E-02 — Authorized Push Payment & mule drain via legitimate workflow (High | Response: Mitigate + Accept residual).**
   Strong authentication does not stop a tricked customer from approving a
   real transfer. Risk scoring on new payees, cooling-off holds for first-time
   large wires, and Confirmation of Payee are the primary defenses.
2. **S-01 / T-02 — SMS-OTP account takeover and swapped-payee MitB (Medium | Response: Mitigate).**
   Generic MFA prompts ("Tap Yes to approve") fail against both AiTM phishing
   and browser malware. Binding the MFA cryptographic signature to the exact
   amount and payee (WYSIWYS) and retiring SMS OTP for wire approvals closes
   both paths.
3. **E-01 — Single-operator back-office override without dual control (Medium | Response: Eliminate).**
   Insider or compromised-ops access to Flow 9 bypasses customer-side controls.
   Enforcing server-side maker-checker approval eliminates single-account fraud.
4. **I-02 — PII leakage into observability/log pipelines (Medium | Response: Eliminate).**
   Regex redaction is brittle as API schemas evolve; switching to explicit
   field-allowlist structured logging eliminates accidental leakage.

## 6. Detection, telemetry & kill-switch runbook

| Risk | Silent-failure signal (SIEM / Fraud Ops) | Target MTTD | Kill switch / containment |
|------|------------------------------------------|-------------|---------------------------|
| E-02 APP / mule funneling | Multiple distinct customers sending first-time transfers to the same external routing+account hash (fan-in mule graph); sudden spike in new-payee wires | < 2 min (inline) / < 15 min (graph) | Auto-route matching transfers to `PENDING_HOLD` queue; global blocklist on confirmed mule beneficiary accounts across all customers |
| S-01 / T-02 ATO & MitB payee swap | New device fingerprint + password reset + new payee within 24h; multiple failed MFA challenges followed by wire attempt | < 1 min | Auto-lock outbound external rails on the account, revoke all active refresh tokens, and require verified out-of-band callback to unlock |
| E-01 Back-office override abuse | Ops user releases > 3 fraud holds in 1 hour, operates outside shift hours, or raises limits on an account with recent contact-info changes | < 5 min | Freeze Flow 9 override capability for that ops principal + hold all unreleased batch wires in the outbound settlement queue |
| T-01 Ledger double-spend / invariant break | Continuous ledger reconciliation detects `sum(debits) != sum(credits)` or any retail account balance `< 0` | < 30 sec | **Automated rail circuit breaker:** immediately pause outbound Flow 5 dispatch globally and page Payments SRE + Fraud On-Call |

## 7. Verification & launch-readiness register

| Risk | Response | Blast radius | Gate / SLA | Owner role | Verification |
|------|----------|--------------|------------|------------|--------------|
| T-01 Double-spend race condition | Eliminate | Systemic / ledger integrity | **Launch blocker** | Core Ledger Eng | Concurrency stress test firing 20 parallel full-balance transfers (same and distinct idempotency keys) asserts exact single debit and zero negative balances. |
| E-01 Single-operator wire override | Eliminate | Multi-account six-figure wires | **Launch blocker** | Payments Ops & SecEng | Integration test where the same ops principal attempts to initiate and approve a Flow 9 override asserts `403`. |
| S-01 / T-02 Phished MFA & swapped payee | Mitigate | Single account (up to daily wire cap) | **Launch blocker** (WYSIWYS for wires > \$5k) / **Q+1** (retire SMS OTP) | Identity & AppSec | Automated test mutating payee account number between challenge creation and signature submission asserts `403` signature mismatch. |
| E-02 APP / mule transfer abuse | Mitigate + Accept residual | Single account (scales in campaigns) | **Launch blocker** (24h new-payee hold) / **Post-launch** (Confirmation of Payee) | Fraud Risk & Product (CRO sign-off on residual) | Integration test submitting a first-time \$15,000 transfer to an unseen payee asserts `PENDING_HOLD` rather than immediate Flow 5 dispatch. |
| I-02 PII in observability logs | Eliminate | Fleet-wide PII exposure | **Post-launch (30 days)** | Platform / Observability | CI test running synthetic SSN + account numbers through Flow 1/4 and asserting zero matches in emitted log/trace sinks. |

## 8. What I got wrong the first time

**"If TLS, MFA, and SQL parameterization are solid, customer money is safe."**
The first pass spent most of its energy on perimeter attacks against the API
Gateway. On a second pass, the highest-impact loss scenarios were *inside*
validly authenticated sessions: concurrent double-spend races against the
ledger (T-01), generic MFA approvals that let MitB malware swap the payee
(T-02), single-operator back-office overrides (E-01), and socially engineered
authorized transfers (E-02). In banking, business-logic and workflow-abuse
controls matter just as much as perimeter authentication.

## 9. Model status

| Field | Value |
|-------|-------|
| Model type | Illustrative reference architecture (generic digital banking design, not a live financial institution) |
| Owner / reviewer | Template maintainer — self-reviewed for structural completeness; treat as a reference pattern, not a production sign-off |
