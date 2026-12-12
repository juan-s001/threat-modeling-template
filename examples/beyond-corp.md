# Worked Example: BeyondCorp Zero-Trust Enterprise Access

A worked threat model for a **BeyondCorp-style zero-trust access architecture**
(inspired by Google's published BeyondCorp design): employees access internal
web applications from any network — home, coffee shop, or office — without a
privileged corporate VPN. Every request is authenticated and authorized on
both **user identity** and **device trust tier** at an internet-facing Access
Proxy.

- **System:** Reference BeyondCorp Access Proxy, Access Control Engine, SSO/IdP,
  Device Inventory, and Trust Inference pipeline.
- **Type:** Proactive design review (illustrative reference architecture;
  **Implemented** / **Partial** / **Proposed** labels below show the shape of a
  finished model rather than a specific employer deployment).
- **In scope:** Device-to-proxy mTLS, user SSO/FIDO2 authentication, device
  posture & trust-tier calculation, per-request authorization at the proxy,
  proxy-to-backend identity assertion, and access audit logging.
- **Out of scope:** Physical endpoint theft with cold-boot attacks, compromise
  of the cloud hypervisor or root CA HSM, and internal application business
  logic after authorization.

## 1. Data flow diagram

![BeyondCorp Zero-Trust Enterprise Access Data Flow Diagram](images/beyond-corp-dfd.svg)

<details>
<summary>Mermaid source (editable text version)</summary>

```mermaid
flowchart LR
    subgraph Untrusted["UNTRUSTED — any network (home / cafe / office)"]
        Device["Managed Employee Device
(TPM client cert + FIDO2)"]
        Attacker["External / Compromised
Endpoint Attacker"]
    end

    subgraph ProxyPlane["TRUST BOUNDARY: Access Proxy & Policy Plane (trusted)"]
        Proxy["Access Proxy (IAP)
mTLS + per-request authz"]
        ACE["Access Control Engine
(user + device tier policy)"]
        IdP["SSO / Identity Provider
(OIDC + FIDO2 MFA)"]
    end

    subgraph TrustPlane["DEVICE TRUST & INVENTORY PLANE"]
        Inventory["Device Inventory DB
(MDM, OS patch, cert serial)"]
        TrustEngine["Trust Inference Engine
(continuous risk tier)"]
    end

    subgraph Backends["PROTECTED INTERNAL APPS & AUDIT"]
        Apps["Internal Web Apps
(HR, Code, Admin)"]
        Audit["Audit & SIEM Pipeline
(per-request access log)"]
    end

    Device -->|1. HTTPS + device mTLS cert| Proxy
    Proxy <-->|2. OIDC / FIDO2 login| IdP
    Proxy <-->|5. per-request authz check| ACE
    ACE -->|3. device trust tier lookup| TrustEngine
    Inventory -->|4. MDM posture & cert sync| TrustEngine
    Proxy -->|6. forwarded req + signed JWT| Apps
    Proxy -->|7. access decision log| Audit
    Attacker -.->|8. phish / replay / bypass proxy| Proxy
```

</details>

## 2. Assets, attackers, and assumptions

### Assets (by data class)

| Asset | Data class | Why it matters |
|-------|-----------|----------------|
| Internal corporate apps & source code | **Restricted** | Primary target; unauthorized access leaks IP or customer data |
| Device client certificates & private keys | **Restricted** | Proves a machine is corporate-managed; theft grants managed-device trust |
| SSO session cookies & signed proxy JWTs | **Restricted** | Bearer credentials for authenticated sessions and backend identity |
| Device Inventory & trust-tier records | **Confidential** | Tampering lets an unpatched or unmanaged device pass as trusted |
| Per-request access audit log | **Confidential** | Required for incident response and forensic reconstruction |
| Access Proxy availability | **Internal** | Outage locks the entire workforce out of internal tools |

### Attackers

- **Credential phisher (external):** targets employees with lookalike login
  pages or adversary-in-the-middle (AiTM) proxies to steal passwords and session
  cookies.
- **Infostealer / malware on a managed device:** runs inside the user's session
  on an otherwise healthy corporate laptop, inheriting its valid TPM cert and
  trust tier.
- **Network / bypass attacker:** probes internal app hostnames or cloud IPs
  directly to sidestep the Access Proxy, or replays captured traffic on untrusted
  Wi-Fi.
- **Disgruntled or compromised insider:** holds valid credentials and a managed
  device, attempting to access higher-tier admin apps or erase their trail.

### Assumptions

- Every network — including the office Wi-Fi — is treated as untrusted.
- Hardware TPM / Secure Enclave prevents direct extraction of the device
  private key (though local malware can still *use* it via OS APIs).
- Internal apps are **not** directly reachable from the internet and **must**
  verify the Access Proxy's signed identity JWT rather than trusting plain HTTP
  headers. That assumption is load-bearing — see **E-01** below.
- The root CA and IdP signing keys live in HSMs and are out of scope.

## 3. STRIDE table

> Note: this is a reference architecture, so **Implemented** / **Partial** / **Proposed** labels illustrate realistic control maturity rather than a specific codebase.

### Spoofing

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| S-01 | Phished credentials + MFA fatigue → session takeover | Credential phisher runs an AiTM proxy against Flow 2 to steal password + TOTP/push approval | H | M | **Implemented:** FIDO2 / WebAuthn phishing-resistant MFA bound to IdP origin; short session lifetimes. **Proposed:** Device-bound session credentials (DBSC) | Low |
| S-02 | Stolen device client cert used from an attacker machine | Attacker copies a soft-stored client cert from disk to spoof a managed device on Flow 1 | H | M if file-based, L if hardware-backed | **Implemented:** Non-exportable private keys generated in TPM / Secure Enclave; short-lived certs rotated via MDM | Low |
| S-03 | Forged identity header sent directly to an internal app | Network attacker reaches an internal app directly and injects `X-Authenticated-User: admin` (Flow 6 / 8) | H | M | **Partial:** Network firewall restricts backends to proxy egress IPs. **Proposed:** Require every backend to verify a short-lived asymmetric JWT signed by the Access Proxy | Medium |

### Tampering

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| T-01 | Spoofed MDM posture report inflates device trust tier | Malware on a managed device tampers with local endpoint agent telemetry sent to Flow 4 so an unpatched/rooted host stays "High Trust" | H | M | **Partial:** Signed MDM agent payloads + server-side cross-check against EDR check-ins. **Proposed:** Hardware-backed remote attestation (TPM quote) before issuing High-Trust tier | Medium |
| T-02 | Policy misconfiguration weakens access rules silently | Operator pushes a buggy Access Control Engine rule granting `all-employees` access to an admin app (Flow 5) | H | M | **Implemented:** Policy-as-code in Git with mandatory security peer review and dry-run diff tests | Low |

### Repudiation

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| R-01 | "That wasn't me accessing the admin panel" | Insider or attacker using a hijacked session denies sensitive actions; backend logs only see the Access Proxy's IP | M | M | **Implemented:** Access Proxy logs user ID, device cert serial, trust tier, and request ID on Flow 7; backends propagate the request ID. **Proposed:** Immutable WORM retention in SIEM | Low |

### Information disclosure

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| I-01 | Internal app metadata / hostnames leaked via proxy error pages or TLS SNI | External attacker enumerates internal app names through unauthenticated redirects or DNS/CT logs (Flow 1 / 8) | M | H | **Partial:** Generic login redirect before app routing; wildcard internal certs where feasible. **Proposed:** Require valid device mTLS cert before revealing app-specific routes | Low |
| I-02 | Sensitive PII / tokens logged in proxy access logs | Proxy logs full query strings (containing OAuth codes or session tokens) to Flow 7 SIEM accessible by broader ops teams | M | M | **Implemented:** Strip query strings and `Authorization` / `Cookie` headers before shipping logs | Low |

### Denial of service

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| D-01 | DDoS against internet-facing Access Proxy locks out workforce | External attacker floods Flow 1 with TLS handshakes or unauthenticated HTTP requests | H | M | **Implemented:** Anycast edge DDoS absorption, pre-auth rate limiting, and fail-open health checks on separate control plane | Low |
| D-02 | Trust Inference Engine outage blocks all employee access | Stale or unreachable Flow 3 / 4 pipeline causes Access Control Engine to fail closed for every user | H | M | **Partial:** Cached trust tiers with bounded 15-minute grace TTL; break-glass emergency policy for incident responders. **Proposed:** Multi-region active-active Trust Inference replicas | Medium |

### Elevation of privilege

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| E-01 | Direct-to-origin bypass skips Access Proxy entirely | Misconfigured cloud security group or legacy VPC peering lets an attacker hit an internal app without passing through Flow 1 / 5 | H | M | **Partial:** Automated cloud posture scan alerts on public IPs. **Proposed:** Enforce mutual TLS between Access Proxy and every backend + mandatory JWT verification in a shared auth middleware library | Medium |
| E-02 | Malware on a managed device rides valid mTLS + session to high-tier apps | Infostealer running in userland uses the browser's active SSO session and OS keystore mTLS cert to exfiltrate data from Restricted apps (Flow 1 → 6) | H | H — malware on an endpoint already sits inside the device trust boundary | **Partial:** Per-app step-up FIDO2 re-auth for high-risk apps; EDR quarantine revokes trust tier within minutes. **Proposed:** Continuous session evaluation (CAE) + isolated browser profiles for tier-0 admin consoles | High — endpoint compromise remains the hardest residual risk in BeyondCorp |

## 4. Top risks (ranked by residual risk)

1. **E-02 — Malware on a managed device riding valid trust (High).**
   BeyondCorp eliminates network-location trust, which shifts the attacker's
   target to the endpoint itself. If malware runs inside a healthy, managed
   laptop, it inherits both the TPM cert and the user's active session.
   Step-up FIDO2 prompts on sensitive actions and fast EDR-to-Trust-Engine
   revocation are the main controls that bound blast radius.
2. **S-03 / E-01 — Direct-to-origin bypass or unsigned identity headers (Medium).**
   If even one internal app trusts a plain `X-Forwarded-User` header or is
   reachable without going through the proxy, the entire zero-trust perimeter
   collapses for that app. Mandatory signed JWT verification + proxy-to-backend
   mTLS closes this structurally.
3. **T-01 — Endpoint posture tampering (Medium).**
   If the Trust Inference Engine trusts self-reported OS state from an
   unattested agent, compromised hosts can stay in High Trust. Hardware-backed
   TPM attestation and independent EDR cross-checks close the gap.
4. **D-02 — Trust Inference / IdP control-plane outage (Medium).**
   Putting identity and device-trust checks in front of *every* internal app
   concentrates availability risk in the policy plane. Bounded caching and
   tested break-glass access for responders are essential.

## 5. Verification — how each top mitigation is proven

| Risk | Mitigation | Verification |
|------|-----------|--------------|
| E-02 Malware on managed device | Step-up FIDO2 for tier-0 apps (**Partial**); EDR quarantine → trust revocation (**Partial**) | Automated test that marks a test device quarantined in MDM/EDR and asserts Flow 5 returns `403` within SLA (< 60s), even with a valid cookie. |
| S-03 / E-01 Direct-to-origin bypass | Backend JWT signature verification + proxy-to-backend mTLS (**Proposed**) | Integration test sending a forged `X-Authenticated-User` header directly to the backend and asserting `401`; CI check verifying every backend uses the shared JWT middleware. |
| T-01 Posture tampering | Signed MDM telemetry + EDR cross-check (**Partial**); TPM attestation (**Proposed**) | Unit/integration test submitting an unsigned or stale posture payload and asserting trust tier downgrades to `Low`. |
| D-02 Control-plane outage | Bounded 15-min tier cache + break-glass path (**Partial**) | Chaos drill in staging disconnecting Trust Inference Engine and confirming cached sessions survive 15 min while new logins fail closed. |

## 6. What I got wrong the first time

**"Once the VPN is gone and every request uses mTLS + FIDO2, we're done."**
The first pass focused heavily on the external edge (Flows 1 and 2) and treated
everything behind the Access Proxy as solved. On a second pass, two much bigger
risks surfaced: (1) the *backend side* of the proxy (Flow 6) is fragile unless
every internal app cryptographically verifies the proxy's signed JWT and refuses
direct traffic, and (2) zero-trust does not neutralize malware *already on a
managed laptop* (E-02) — it makes fast revocation and per-action step-up auth
the real line of defense.
