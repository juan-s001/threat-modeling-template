# Worked Example: A Personal File-Sharing Service

A complete mini threat model, worked end to end, for a system that
is deliberately *not* Doorkeeper and not any real employer's system:
a small web service where a signed-in user uploads a file, gets a
share link, and anyone with the link can download the file. One
server, one database, one file store. The point is the shape of the
work, not the system.

## 1. Data flow diagram

![Personal File-Sharing Service Data Flow Diagram](images/file-sharing-dfd.svg)

<details>
<summary>Mermaid source (editable text version)</summary>

```mermaid
flowchart LR
    subgraph Internet["UNTRUSTED — internet"]
        Visitor["Anyone with a link"]
        Attacker["Attacker"]
    end

    subgraph Users["USERS — authenticated"]
        Owner["File owner
(session cookie)"]
    end

    subgraph Service["TRUST BOUNDARY: File-sharing service (trusted)"]
        Web["Web server
upload / download / share"]
        Auth["Session auth"]
        Links["Share-link store
(random token → file)"]
    end

    subgraph Storage["DATA — trusted host, untrusted content"]
        DB["Database
(users, files, links)"]
        Files["File store
(uploaded files)"]
    end

    Owner -->|1. upload file| Web
    Web -->|2. check session| Auth
    Web -->|3. store| Files
    Web -->|4. record| DB
    Web -->|5. share link| Owner
    Visitor -->|6. download via link| Web
    Web -->|7. look up token| Links
    Web -->|8. serve file| Visitor
    Attacker -->|9. guess token / upload malware| Web
```

</details>

## 2. Assets and assumptions

**Assets:** uploaded files (private by default); share-link tokens
(bearer access to a file); user credentials and sessions; the
database (who owns what); availability of downloads.

**Assumptions:** the host and the database are trusted; TLS
terminates at the server; the file store is on the same host;
uploaded files are *content*, never executed. The last assumption
is the one most likely to be wrong, and it is load-bearing — see
E-02 below.

**Attackers:** an opportunistic outsider guessing tokens; a
malicious uploader who treats the file store as an execution
surface; a careless owner who forwards a link. The STRIDE rows
below name one of these three.

## 3. STRIDE table

> Note: this system is fictional, so the **Implemented** / **Partial** / **Proposed** labels below are fictional too — they show the shape of a finished table, not controls that exist in code. In a real model, Implemented means "in code — name the file".

### Spoofing

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| S-01 | Session cookie theft → account takeover | Attacker steals a cookie (XSS, network) and uploads / deletes as the owner | H | M | **Implemented:** HttpOnly, Secure, SameSite cookies; session expiry. **Proposed:** rotate session on password change | Medium |
| S-02 | Share-link token guessed | Attacker enumerates short or predictable tokens | H | L if tokens are long and random, H if they are sequential | **Implemented:** 128-bit random token. **Proposed:** rate-limit download attempts per IP | Low |

### Tampering

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| T-01 | Upload path traversal — file written outside the store | Attacker supplies a filename with `../` | H | M | **Implemented:** server-generated filenames; original name stored only as metadata | Low |
| T-02 | Uploaded file replaced after sharing | Owner (or attacker with the session) replaces a shared file's contents; link holders get different content | M | M | **Partial:** file hash recorded at upload and shown on download, but not enforced. **Proposed:** immutable versions per link | Medium |

### Repudiation

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| R-01 | "I never shared that file" | Owner denies creating a share link | M | M | **Implemented:** audit log of link creation with user, file, and time. **Proposed:** tamper-evident log | Medium |

### Information disclosure

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| I-01 | Link forwarded / leaked — file readable by anyone with it | Owner shares a link in a chat; it is forwarded | H | H — links are bearer tokens, and forwarding is normal use | **Partial:** links expire after 7 days by default. **Proposed:** optional password on a link; revoke a link | Medium — expiry bounds it, forwarding is still possible inside the window |
| I-02 | Directory listing / enumeration of files | Attacker lists the file store or guesses file IDs | H | L | **Implemented:** no listing endpoint; files served only via token lookup | Low |

### Denial of service

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| D-01 | Storage exhaustion via huge uploads | Attacker uploads many large files | M | H | **Implemented:** 100 MB per-file cap, per-user quota. **Proposed:** per-IP rate limit on uploads | Low |

### Elevation of privilege

| ID | Threat | Attacker / path | Impact | Likelihood | Mitigation | Residual |
|----|--------|-----------------|--------|------------|------------|----------|
| E-01 | Uploaded HTML / script executed in a victim's browser | Attacker uploads an HTML file; a visitor downloads it and the browser renders it from the service's origin, running the attacker's script as the service | H | M — the file store serves content, and content type is attacker-influenced | **Partial:** `Content-Disposition: attachment` on downloads. **Proposed:** serve files from a separate, cookie-less origin with `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff` | Medium — attachment disposition helps, but a single misconfigured route re-opens it |
| E-02 | Uploaded file executed on the server | A thumbnailer, previewer, or virus scanner parses the file and a parser bug gives code execution | H | L | **Proposed:** no server-side parsing of uploaded content; if previews are added, run them in a sandbox | Medium — proposed, not built |

## 4. Crown-jewel attack tree & blast radius

**Attacker goal:** Read private uploaded files belonging to another user, or
hijack a file owner's account via stored content execution.

```mermaid
flowchart TD
    Goal["GOAL: Unauthorized access to private files or owner account\n(Blast radius: single shared file → full user account takeover)"]
    Goal --> P1["Path 1 (OR): Stored XSS via uploaded HTML/SVG\n[ATT&CK T1189 / E-01]"]
    Goal --> P2["Path 2 (OR): Obtain forwarded / leaked bearer link\n[ATT&CK T1528 / I-01]"]
    Goal --> P3["Path 3 (OR): Server-side code execution via file parser\n[ATT&CK T1190 / E-02]"]

    P1 --> P1A["(AND) Upload crafted .html/.svg file on Flow 1"]
    P1 --> P1B["(AND) Route serves inline on main origin → steals owner session / actions"]

    P2 --> P2A["(AND) Owner pastes link in chat / email (Flow 5)"]
    P2 --> P2B["(AND) Unintended recipient downloads within 7-day window (Flow 6/8)"]

    P3 --> P3A["(AND) Future thumbnailer / AV scanner parses uploaded file"]
    P3 --> P3B["(AND) Memory-corruption / parser bug executes code on Web host"]
```

## 5. Top risks (ranked by residual risk)

1. **I-01 — Link forwarding (Medium | Response: Mitigate + Accept residual).**
   Bearer links are the product's core design, and forwarding is normal use.
   Expiry bounds it; passwords and revocation would close more of it.
2. **E-01 — Stored content executed in the browser (Medium | Response: Eliminate).**
   The "files are content, never executed" assumption is enforced by one
   header. A separate, cookie-less download origin eliminates the risk.
3. **T-02 / R-01 — Shared file replaced, or sharing denied (Medium | Response: Mitigate).**
   Both come back to the same gap: the audit trail records the link, not the
   content hash it pointed to at the time.

## 6. Detection, kill-switch & launch-readiness

| Risk | Response | Blast radius | Gate | Detection signal & kill switch | Verification |
|------|----------|--------------|------|--------------------------------|--------------|
| E-01 Stored content executed | Eliminate | Full owner account (if same origin) | **Launch blocker** (separate origin + `nosniff` + CSP sandbox) | Synthetic canary downloads `.html` fixture and alerts if `Content-Disposition` or download origin drifts; edge rule forces `attachment` header | Test downloading `.html` asserts response headers; config test asserts file origin sets/accepts zero cookies. |
| I-01 Link forwarding | Mitigate + Accept residual | Single shared file | **Launch blocker** (7-day expiry) / **Post-launch** (revocation + password) | Alert on > 20 distinct IPs downloading one private link in 1 hour; owner one-click link revoke immediately invalidates token in Share-Link Store | Test asserting a link older than 7 days returns `410 Gone`; test asserting revoked link returns `404`. |
| T-02 / R-01 File replaced after sharing | Mitigate | Single link integrity | **Post-launch (30 days)** | Audit log flags hash change on an active share token; immutable-version mode prevents silent overwrite | Test replacing a shared file asserts hash mismatch detection / immutable version enforcement. |

## 7. What I got wrong the first time

**"Authentication is the hard part."** The first pass spent most
of its time on sessions and tokens. The second pass showed the
interesting threats are in the *content*: a file is not just data,
it is something a browser may execute and a server may parse.
The auth table is the shortest one in the model, and the content
rows are the ones that rank highest. That is a common shape —
the threat you came in worried about is rarely the one that
ranks first once the data flows are drawn.

## 8. Model status

| Field | Value |
|-------|-------|
| Model type | Illustrative reference architecture (fictional starter example, not a live production system) |
| Owner / reviewer | Template maintainer — self-reviewed for structural completeness; treat as a starting pattern, not a production sign-off |
