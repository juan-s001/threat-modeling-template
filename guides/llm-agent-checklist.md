# Checklist: Threat Modeling an LLM-Agent System

LLM-agent systems have threat shapes that a generic web-service
checklist misses. Run through this list after your STRIDE table,
and add a row for anything you have not covered.

## The agent loop

- [ ] **Indirect prompt injection** — Can tool output (a file, a web
  page, a DB row, an API response) contain instructions the agent
  will follow? Is output scanned *after* execution and *before*
  it reaches the agent?
- [ ] **Injection via tool arguments** — Can the agent be tricked
  into forming a dangerous call (path traversal, destructive
  command, destructive SQL, external URL)? Are arguments validated
  independently of the agent's intent?
- [ ] **Multi-step injection** — Can a benign-looking first step
  (read a file) set up a harmful second step (the file tells the
  agent to call a destructive tool)? Is there a control that looks
  across steps, or only within one call?
- [ ] **Prompt disclosure** — Can tool output ask the agent to reveal
  its system prompt, policy, or instructions? Is that shape blocked?
- [ ] **Model as attacker surface** — Is the model itself in scope?
  If not, say so explicitly, and say what controls the *system
  around* the model instead.

## Identity and authorisation

- [ ] **Agent identity** — Is each agent authenticated separately?
  Are keys bearer tokens, and if so, what happens when one is
  stolen? Is there expiry, rotation, or revocation?
- [ ] **Confused deputy** — Does the gateway authorise the *tool*
  or the *intent*? Can a well-formed, in-policy call still do the
  wrong thing (read a sensitive file inside the sandbox, call an
  admin endpoint on an allowlisted host)?
- [ ] **Tool scope** — Is the most powerful tool (`run_command`,
  code execution, external send) allowlisted narrowly? What happens
  the day a new command or tool is added?
- [ ] **Human approval** — Do high-risk actions route to a human?
  Do approvals expire? Are they re-validated against current
  policy at approval time? Can approval IDs be guessed?
- [ ] **Tenancy** — If more than one tenant or user shares the
  system, is data isolated per tenant (sandbox, tables, keys), or
  only labelled?

## Data

- [ ] **Secrets in output** — Do legitimate tool outputs contain
  secrets or PII? Are they redacted before they reach the agent?
  Are they redacted before they reach the *log*?
- [ ] **Secrets in logs** — Do audit records, error messages, or
  BLOCK reasons echo attacker-controlled text or secret values?
- [ ] **Data at rest** — Are policy files, audit logs, and stored
  keys protected from tampering on the host? Is the audit log
  tamper-evident, or just a file?
- [ ] **Egress / SSRF** — Can the agent reach internal hosts, the
  cloud metadata address, or non-allowlisted hosts via a tool
  call, a redirect, or a DNS change between check and connect?

## Availability and abuse

- [ ] **Rate limits** — Are they per-agent *and* per-tool? Sliding
  window or fixed window (and does a boundary burst slip through)?
  Is approval creation rate-limited separately?
- [ ] **Resource caps** — Are output size, request body size, and
  execution time capped? What happens on a huge or hanging tool call?
- [ ] **Approval fatigue** — Can an agent flood the approval queue
  so a real approval is buried or clicked in haste?

## Detection and evidence

- [ ] **Audit completeness** — Is every decision audited, including
  BLOCKs and rejected approvals? Are policy changes audited?
- [ ] **Audit integrity** — Can the log be edited or deleted without
  detection? Is there hash-chaining, signing, or remote shipping?
- [ ] **Eval / regression** — Is there a test set of benign cases
  (must allow) and attack cases (must block)? Are false positives
  measured, not just blocks? Does a change to a rule move the
  numbers visibly?
- [ ] **Scanner failure modes** — If the detector is a regex list,
  what paraphrases does it miss? If it is a classifier, what are
  its false-positive and false-negative rates on held-out data?
  Is the adoption bar written down before the model is adopted?
- [ ] **Map to adversary frameworks** — For the top threats, name
  the MITRE ATT&CK technique a realised attack would use
  (e.g. stolen key → T1078 Valid Accounts; log tampering →
  T1070.002). For LLM-specific threats (prompt injection, context
  manipulation), use **MITRE ATLAS**, ATT&CK's AI counterpart —
  ATT&CK has no clean equivalent for them. (ATLAS v5.4.0: direct
  prompt injection is AML.T0051; indirect prompt injection via
  tool output is AML.T0054.) If a threat has no
  clean mapping, say so; a forced mapping is worse than none.

## Supply chain and deployment

- [ ] **Dependencies** — What third-party packages, models, or
  downloads does the system trust at build or run time?
- [ ] **Tool provenance** — Is a tool's origin verified before an
  agent may use it, or only what it is allowed to do?
- [ ] **Deployment** — Does the threat model change when the system
  moves from loopback to a network? Is admin disabled or protected
  when exposed? Is TLS and real auth in front of it?
- [ ] **Error oracles** — Do detailed error reasons let an attacker
  distinguish "wrong key" from "right key, wrong tool"? Is there a
  generic-reasons mode?
