# Worked Example: Healthcare Patient Portal & EHR Service

A worked threat model for an **integrated healthcare patient portal and
electronic health record (EHR) service**: patients and authorized caregivers
view lab results, request prescription refills, and message their care team,
while clinicians chart visits, order labs/prescriptions, and exchange records
with external pharmacies and labs over HL7/FHIR.

- **System:** Reference Healthcare Service (Patient Web/Mobile Portal,
  Clinician EHR Workstation, API Gateway, Identity & Consent Engine, Clinical
  / FHIR Service, EHR Database, External Pharmacy & Lab Exchange, and HIPAA
  Audit / Privacy Monitor).
- **Type:** Proactive design review (generic integrated health-service
  reference architecture — not tied to any specific healthcare provider;
  **Implemented** / **Partial** / **Proposed** labels illustrate realistic
  control maturity).
- **In scope:** Patient & proxy-caregiver portal access, clinician EHR access
  and Break-the-Glass emergency overrides, care-team & consent authorization,
  SMART-on-FHIR third-party app scopes, external lab/pharmacy record exchange,
  and PHI access auditing.
- **Out of scope:** Medical IoT / bedside infusion pumps, hospital building
  physical security, medical billing / insurance clearinghouse EDI internals,
  and clinical diagnostic accuracy.

## 1. Data flow diagram

![Healthcare Patient Portal and EHR Data Flow Diagram](images/healthcare-portal-dfd.svg)

<details>
<summary>Mermaid source (editable text version)</summary>

```mermaid
flowchart LR
    subgraph Untrusted["UNTRUSTED — internet / patient devices"]
        Patient["Patient / Proxy Caregiver
(Web / Mobile portal)"]
        Attacker["External Attacker
(phishing / FHIR scraping)"]
    end

    subgraph ClinicalZone["CLINICAL WORKSTATIONS — MANAGED"]
        Clinician["Clinician / Nurse
(EHR workstation / badge)"]
    end

    subgraph Edge["TRUST BOUNDARY: Portal & Access Control"]
        Portal["Patient Portal & API Gateway
(TLS, WAF, OAuth/SMART-on-FHIR)"]
        Consent["Identity, RBAC & Consent Engine
(care-team ABAC, Break-the-Glass)"]
    end

    subgraph Core["TRUST BOUNDARY: Clinical & FHIR Core"]
        Clinical["Clinical / FHIR Service
(charts, Rx, labs, messaging)"]
        EHR["EHR Database (PHI)
(records, allergies, meds)"]
    end

    subgraph AuditZone["PRIVACY & COMPLIANCE AUDIT"]
        Audit["HIPAA Audit Log & Privacy Monitor
(every PHI read + BTG alerts)"]
    end

    subgraph External["EXTERNAL — HEALTHCARE EXCHANGE"]
        Partners["External Labs, Pharmacies & HIE
(HL7 / FHIR / NCPDP)"]
    end

    Patient -->|1. labs, Rx refill, messages| Portal
    Portal <-->|3. auth, consent & FHIR scopes| Consent
    Portal --> Clinical
    Clinician -->|2. chart, orders, Break-the-Glass| Clinical
    Clinical <-->|3. care-team & BTG check| Consent
    Clinical <-->|4. read / write PHI| EHR
    Clinical -->|5. Rx & lab orders| Partners
    Partners -->|6. lab results & HIE records| Clinical
    Clinical -->|7. PHI access & BTG events| Audit
    Attacker -.->|8. phish / token abuse / scrape| Portal
    Clinician -.->|9. insider snooping - out-of-care| Clinical
```

</details>

## 2. Assets, attackers, and assumptions

### Assets (by data class)

| Asset | Data class | Why it matters |
|-------|-----------|----------------|
| Electronic Protected Health Information (ePHI: diagnoses, labs, meds, sensitive notes) | **Restricted** | Severe privacy harm, HIPAA regulatory penalties, extortion risk |
| Clinical integrity (allergies, active medications, lab results) | **Restricted** | **Patient safety** — tampered data can cause wrong medication or missed treatment |
| EHR & clinical ordering availability | **Restricted** | **Patient safety** — downtime during active care delays treatment |
| Patient/proxy & clinician credentials, SMART-on-FHIR OAuth tokens | **Restricted** | Compromise grants unauthorized PHI access or fraudulent Rx ordering |
| Patient consent, proxy relationships, & adolescent privacy flags | **Confidential** | Tampering or misconfiguration exposes restricted records to unauthorized family members |
| HIPAA PHI access & Break-the-Glass audit log | **Confidential** | Required for breach investigation, patient accounting of disclosures, and insider detection |

### Attackers

- **External PHI harvester / ransomware actor:** targets patient credentials,
  public-facing portal APIs, or third-party integrations to exfiltrate PHI for
  extortion or encrypt EHR systems.
- **Curious or malicious insider (clinician / staff):** holds legitimate EHR
  credentials and abuses Flow 2 / 9 (or Break-the-Glass) to snoop on VIPs,
  coworkers, or family members outside their assigned care team.
- **Unauthorized family member / ex-proxy:** attempts to view a dependent's
  or estranged partner's confidential notes via stale proxy access on Flow 1.
- **Over-privileged third-party app (SMART-on-FHIR) or web tracker:** collects
  more PHI than necessary via broad OAuth scopes or client-side analytics
  scripts embedded in the patient portal.

### Assumptions

- Patient-facing web/mobile traffic uses TLS 1.3; external lab/pharmacy
  exchanges (Flows 5 and 6) use mTLS over dedicated healthcare networks or
  signed FHIR bundles.
- Clinicians *must* have a **Break-the-Glass (BTG)** emergency override for
  unconscious or emergency-room patients — blocking emergency access is a
  patient-safety hazard. Therefore, BTG is controlled by **friction +
  mandatory reason + real-time privacy audit**, not prohibition.
- External lab results arriving on Flow 6 are treated as untrusted input until
  schema-validated and matched against an open order and verified patient ID.

## 3. STRIDE table

> Note: this is a generic reference architecture, so **Implemented** / **Partial** / **Proposed** labels illustrate realistic control maturity rather than a specific healthcare system.

### Spoofing

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| S-01 | Patient account takeover leaks sensitive medical history | External attacker phishes or credential-stuffs a patient login on Flow 1 / 8 and downloads full visit notes and lab history | H | M | **Implemented:** MFA enrollment for portal accounts, brute-force lockouts, and login alerts. **Proposed:** Mandatory phishing-resistant MFA / passkeys for proxy delegation and full-record export | Medium — optional MFA leaves non-enrolled patients exposed |
| S-02 | Unlocked exam-room workstation used to view charts or order Rx | Opportunistic actor uses an unattended clinician terminal on Flow 2 while a clinician's session is still active | H | M | **Implemented:** Smart-card / proximity badge tap-in with 2-minute idle screen lock; separate DEA EPCS two-factor signing for controlled-substance Rx | Low |

### Tampering

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| T-01 | Malformed or tampered external lab result corrupts patient chart | Compromised partner or parser bug on Flow 6 attaches wrong lab values or mismatched patient ID to an EHR record (patient-safety risk) | H | L | **Implemented:** Strict HL7/FHIR schema validation, partner mTLS + message signing, and multi-identifier patient matching (MRN + DOB + name) with quarantine queue on mismatch | Low |
| T-02 | Tampered patient-portal message or Rx refill request injects malicious content | Attacker submits crafted HTML/script or altered medication ID in a Flow 1 refill/message payload that renders in the clinician's EHR viewer | H | M | **Implemented:** Plain-text-only patient messaging (strict output encoding in EHR viewer); Rx refill API accepts only existing active prescription IDs owned by the patient | Low |

### Repudiation

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| R-01 | Clinician denies snooping on a chart or altering an order | Insider accesses an out-of-care patient chart on Flow 9 or modifies a note and claims system error | H | M | **Implemented:** Immutable append-only HIPAA audit log (Flow 7) records user ID, patient MRN, action, timestamp, workstation ID, and BTG justification; EHR notes are versioned (addendum-only, never overwritten) | Low |

### Information disclosure

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| I-01 | Stale proxy-caregiver access exposes confidential adolescent or sensitive records | Parent or ex-spouse uses a previously granted proxy link on Flow 1 to read protected behavioral-health or reproductive records | H | M | **Partial:** Automated proxy downgrade at age threshold (e.g., 13/18) and manual revocation. **Proposed:** Fine-grained data segmentation (42 CFR Part 2 / sensitive-note tags) enforced centrally in Flow 3 Consent Engine | Medium — coarse proxy rules still leak newly sensitive encounters |
| I-02 | Third-party analytics / tracking pixels on patient portal leak PHI | Marketing or analytics scripts loaded in the Patient Portal (Flow 1) transmit page URLs, appointment specialties, or IP+session identifiers to external ad/analytics vendors | H | H — widespread real-world healthcare portal failure mode | **Partial:** Strict Content-Security-Policy (CSP) on authenticated portal routes. **Proposed:** Zero third-party scripts on authenticated portal pages + automated CI/browser check failing builds on any non-first-party network request | Medium — easy to re-introduce via tag managers without CI enforcement |
| I-03 | Insider snooping on VIP or coworker charts outside care team | Curious staff member queries Flow 2 / 9 for a patient not on their assigned schedule | H | M | **Partial:** Care-team ABAC blocks routine access, with Break-the-Glass fallback. **Proposed:** Automated ML/rule-based privacy monitor on Flow 7 alerting within 24 hours on VIP, coworker, same-address, or high-volume chart lookups | Medium — detection is detective rather than preventive for emergency-eligible roles |

### Denial of service

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| D-01 | Ransomware or portal API flood disrupts EHR availability during clinical care | External attacker floods Flow 1 / 8 or compromises an internal endpoint to encrypt Flow 4 EHR Database (direct patient-safety risk) | H | M | **Implemented:** Isolated clinician EHR network path separate from internet-facing Patient Portal (portal can be shed under load without affecting clinicians); immutable offline/air-gapped backups with tested downtime procedures. **Proposed:** Quarterly clinical downtime + rapid-restore drills | Medium — recovery time still dictates clinical impact |

### Elevation of privilege

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| E-01 | Silent abuse of Break-the-Glass (BTG) emergency override | Insider invokes BTG on Flow 2 / 3 to bypass care-team ABAC repeatedly without a legitimate clinical emergency | H | M | **Implemented:** BTG requires re-authentication, a mandatory free-text/coded clinical reason, and time-bounds access to 4 hours. **Proposed:** Mandatory privacy-office review queue for 100% of BTG events within 48 hours + automated supervisor escalation | Medium — effective only if privacy-office review actually happens |
| E-02 | Over-privileged SMART-on-FHIR third-party app exfiltrates bulk PHI | Malicious or compromised third-party health app tricks a patient into approving overly broad OAuth scopes on Flow 1 / 3 (or abuses a misconfigured client credential) | H | M | **Partial:** App registration vetting and per-resource FHIR scope consent screen. **Proposed:** Enforce granular resource-level scopes, block `system/*` bulk scopes for patient-facing apps, short-lived access tokens, and per-app rate/volume caps | Medium — patients routinely click through OAuth consent screens |

## 4. Crown-jewel attack tree & blast radius

**Attacker goal:** Exfiltrate bulk ePHI (> 500 patients, triggering mandatory
HHS OCR public breach reporting and regulatory penalties) **or** disrupt/corrupt
active clinical care.

```mermaid
flowchart TD
    Goal["GOAL: Mass ePHI exfiltration or clinical-safety disruption\n(Blast radius: >500-patient HIPAA breach / patient harm)"]
    Goal --> P1["Path 1 (OR): Silent client-side PHI leak via portal trackers\n[ATT&CK T1185 / T1567]"]
    Goal --> P2["Path 2 (OR): Bulk PHI harvest via over-scoped FHIR app\n[ATT&CK T1528 / T1550.001]"]
    Goal --> P3["Path 3 (OR): Insider Break-the-Glass snooping\n[ATT&CK T1078]"]
    Goal --> P4["Path 4 (OR): Ransomware / EHR outage during clinical care\n[ATT&CK T1486 / T1499]"]

    P1 --> P1A["(AND) Tag-manager or marketing pixel loads on authenticated Flow 1 route"]
    P1 --> P1B["(AND) URL path / specialty / IP+cookie sent to third-party ad vendor"]

    P2 --> P2A["(AND) Malicious or compromised SMART-on-FHIR app registers broad scopes"]
    P2 --> P2B["(AND) Patients click through consent OR app abuses bulk export endpoint"]

    P3 --> P3A["(AND) Staff member invokes Flow 2/3 Break-the-Glass on VIP / coworker"]
    P3 --> P3B["(AND) Privacy-office review queue is backlogged or unmonitored"]

    P4 --> P4A["(AND) Portal DDoS or compromised workstation pivots into Flow 4 EHR"]
    P4 --> P4B["(AND) Clinicians lose access to active med lists, allergies, and lab ordering"]
```

**Blast-radius sizing:**
- **Path 1 (Portal trackers, I-02):** *Entire active portal user base*
  (thousands to millions of patients) — silently leaks every authenticated
  visit until discovered, routinely triggering class-action and OCR
  enforcement.
- **Path 2 (Over-scoped FHIR app, E-02):** Scales to every patient who
  authorizes the app (or the entire EHR if a `system/*` bulk credential leaks).
- **Path 3 (Insider BTG snooping, I-03 / E-01):** Bounded to individual
  targeted charts (1–50 patients), but high legal/reputational impact for VIP
  or behavioral-health records.
- **Path 4 (EHR outage / lab tampering, D-01 / T-01):** *Direct patient-safety
  impact* across all active clinics/hospitals during the outage window.

## 5. Top risks (ranked by residual risk)

1. **I-02 — Third-party portal trackers leaking PHI (Medium, high likelihood | Response: Eliminate).**
   Even when the backend is locked down, a single analytics or tag-manager
   script on an authenticated portal page leaks condition/appointment metadata
   to third parties. Eliminating third-party scripts inside the authenticated
   portal and enforcing that via CSP + automated browser tests closes it
   structurally.
2. **I-01 / I-03 / E-01 — Proxy over-exposure, insider snooping, and BTG abuse (Medium | Response: Mitigate + Accept residual).**
   Healthcare access control is inherently contextual (care-team relationship,
   patient age/consent, and emergency overrides). Fine-grained sensitive-data
   segmentation in the Consent Engine paired with timely privacy-office review
   of every Break-the-Glass event keeps insider and proxy risk bounded.
3. **D-01 — EHR / clinical workflow unavailability during care (Medium | Response: Mitigate).**
   Because EHR downtime is a patient-safety event, decoupling the public
   Patient Portal from the Clinician EHR path and maintaining immutable
   backups with rehearsed downtime procedures are critical.
4. **S-01 / E-02 — Patient account takeover & over-scoped FHIR apps (Medium | Response: Mitigate).**
   Making phishing-resistant MFA mandatory for high-risk actions (record
   exports, proxy delegation) and capping third-party FHIR scopes reduces bulk
   PHI exposure.

## 6. Detection, telemetry & kill-switch runbook

| Risk | Silent-failure signal (Privacy Monitor / SIEM) | Target MTTD | Kill switch / containment |
|------|------------------------------------------------|-------------|---------------------------|
| I-02 Portal tracker PHI leak | CSP `report-uri` violation on authenticated portal routes; synthetic browser monitor detects outbound request to any non-first-party domain | < 10 min | Automated edge CSP header override (`connect-src 'self'; script-src 'self'`) + emergency rollback of frontend/tag-manager release |
| E-01 / I-03 BTG & insider snooping | Flow 7 logs BTG access on a VIP, coworker, same-last-name, or same-address patient; > 20 out-of-care chart reads in 1 hour | < 15 min (VIP/bulk) / < 24 hr (routine BTG) | Automated supervisor + Privacy Officer ticket; immediate temporary EHR session revocation for bulk-export anomalies |
| E-02 Over-scoped FHIR app exfil | Single OAuth `client_id` pulls > 5x baseline patient records/min or calls bulk `$export` unexpectedly | < 5 min | Instant OAuth client revocation at Flow 3 Consent Engine (invalidates all active tokens for that third-party `client_id`) |
| D-01 Portal flood / EHR ransomware | Flow 1 API error rate spike or abnormal mass-read/write pattern against Flow 4 EHR DB | < 2 min | Shed internet-facing Patient Portal traffic at edge WAF while keeping isolated Clinician EHR network online; initiate clinical downtime read-only replica if Flow 4 is impacted |

## 7. Verification & launch-readiness register

| Risk | Response | Blast radius | Gate / SLA | Owner role | Verification |
|------|----------|--------------|------------|------------|--------------|
| I-02 Portal tracker PHI leak | Eliminate | All portal patients (> 500 OCR threshold) | **Launch blocker** | Web Platform & Privacy Eng | Headless-browser CI test loading every authenticated portal route fails build if any network request targets a non-first-party origin. |
| E-01 / I-03 BTG & insider snooping | Mitigate + Accept residual | Individual targeted charts | **Launch blocker** (BTG re-auth + 4h expiry + Flow 7 alert) | Clinical IAM & Privacy Officer (CPO sign-off on residual) | Integration test triggering BTG for a non-care-team patient asserts (a) Flow 7 emits high-priority privacy alert and (b) access returns `403` after 4 hours. |
| I-01 Proxy / sensitive-record segmentation | Mitigate | Sensitive adolescent / behavioral health PHI | **Launch blocker** | Consent & EHR Eng | Authorization matrix tests verifying parent proxy receives `403` on records tagged `CONFIDENTIAL_ADOLESCENT` or `42_CFR_PART_2`. |
| D-01 Portal load impacting clinicians | Mitigate | Active clinical care (patient safety) | **Launch blocker** (network isolation) / **Quarterly** (downtime drill) | Clinical SRE | Load test saturating Flow 1 Patient Portal gateway confirms Flow 2 Clinician EHR p99 latency remains < 200 ms. |
| E-02 Over-scoped SMART-on-FHIR apps | Mitigate | Multi-patient bulk PHI | **Post-launch (30 days)** | Interop / FHIR Team | Integration test verifying a patient-facing OAuth client requesting `system/*.read` is rejected (`400 invalid_scope`) and revoking a `client_id` kills active tokens immediately. |

## 8. What I got wrong the first time

**"Healthcare threat modeling is basically PII confidentiality plus HIPAA encryption at rest."**
The first pass focused on database encryption and external attackers breaching
the EHR directly. On a second pass, the sharpest risks were uniquely clinical:
(1) **integrity and availability are patient-safety concerns** (a mismatched
external lab result on Flow 6 or an EHR outage during care can hurt someone),
(2) **Break-the-Glass cannot be eliminated** — it has to be bounded by friction
and audited, and (3) **client-side tracking pixels on the patient portal**
(I-02) quietly exfiltrate PHI through the browser even when every backend API
check is airtight.

## 9. Model status

| Field | Value |
|-------|-------|
| Model type | Illustrative reference architecture (generic integrated health-service design, not a live healthcare provider) |
| Owner / reviewer | Template maintainer — self-reviewed for structural completeness; treat as a reference pattern, not a production sign-off |
