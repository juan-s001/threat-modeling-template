# Guide & Checklist: Threat Modeling Agentic AI Systems

Traditional web-service STRIDE models assume code and data stay separated.
Autonomous LLM agents break that assumption: untrusted text retrieved from a
file, database, RAG corpus, or external API enters the same context window as
system instructions and directly steers tool execution.

Use this guide alongside [method.md](method.md) whenever your system includes
an LLM that calls tools, reads untrusted content, retains memory across
sessions, or delegates work to other agents.

---

## 1. Agentic trust boundaries

Before running STRIDE, draw these six agent-specific trust boundaries on your
DFD — most real-world agent vulnerabilities sit on a boundary the first draft
forgot to draw:

```mermaid
flowchart LR
    User["User / Caller"] -->|B1: Untrusted prompt| Orch["Agent Orchestrator\n& System Prompt"]
    Orch <-->|B2: Context + tool calls| Model["LLM / Foundation Model"]
    Orch -->|B3: Tool call + args| Gateway["Tool Gateway / MCP Host\n(Policy, Authz, Sandbox)"]
    Gateway <-->|B4: Untrusted external data| World["Files, DBs, APIs,\nWeb, MCP Servers"]
    Orch <-->|B5: Read / write state| Memory["Long-Term Memory\n& RAG Vector Store"]
    Orch <-->|B6: Delegated task| Peer["Peer / Sub-Agent\n(Separate Privilege Scope)"]
```

| Boundary | What crosses it | Classic failure mode |
|----------|----------------|----------------------|
| **B1 — User ↔ Orchestrator** | User prompts, uploaded files, session identity | Direct prompt injection, cross-tenant session confusion |
| **B2 — Orchestrator ↔ Model** | System prompt, conversation history, tool schemas, raw tool outputs | Model treats retrieved data as instructions; system prompt or secret leakage |
| **B3 — Orchestrator ↔ Tool Gateway / MCP** | Tool names, arguments, agent identity tokens | Confused deputy, argument injection, excessive agency, poisoned MCP tool descriptions |
| **B4 — Tool ↔ External World** | File contents, DB rows, HTTP/API responses, web pages | Indirect prompt injection, SSRF / DNS rebinding, covert data exfiltration via query params |
| **B5 — Agent ↔ Memory / RAG Store** | Persisted summaries, user preferences, indexed documents | Memory poisoning (sleeper payloads across sessions), RAG retrieval manipulation, cross-tenant leakage |
| **B6 — Agent A ↔ Agent B (Multi-Agent)** | Delegated sub-tasks, shared scratchpads, inherited credentials | Cross-agent compromise, privilege laundering (low-priv agent invokes high-priv peer) |

---

## 2. Ten-category agentic threat taxonomy

Map every agentic threat to established adversary frameworks so engineering
and detection teams share a common vocabulary — **OWASP Top 10 for LLM
Applications**, **OWASP Agentic AI Threats**, and **MITRE ATLAS**. (If a
threat is a pure design gap like confused-deputy authorization with no clean
technique ID, say so rather than forcing a mapping.)

| # | Threat category | Concrete example | OWASP LLM / Agentic | MITRE ATLAS |
|---|-----------------|------------------|---------------------|-------------|
| 1 | **Direct prompt injection** | User crafts input that overrides system instructions or bypasses policy framing | LLM01: Prompt Injection | `AML.T0051.000` LLM Prompt Injection: Direct |
| 2 | **Indirect prompt injection** | Attacker plants instructions in a web page, ticket, DB row, or file that the agent reads via a tool | LLM01: Prompt Injection / Agentic Goal Hijack | `AML.T0051.001` Indirect / ATT&CK `T1698` |
| 3 | **Excessive agency** | Agent holds broad write/delete/send permissions or executes destructive actions without human approval | LLM06: Excessive Agency | `AML.T0053` AI Agent Tool Invocation |
| 4 | **Tool abuse & argument injection** | Hijacked agent supplies `../` path traversal, shell metacharacters, stacked SQL, or internal SSRF URLs to a legitimate tool | LLM06: Excessive Agency / Tool Misuse | `AML.T0053` / ATT&CK `T1059`, `T1190` |
| 5 | **Memory poisoning** | Malicious instruction persists into long-term agent memory or conversation summaries, re-triggering in future clean sessions | Agentic Memory Poisoning | `AML.T0080.000` AI Agent Context Poisoning: Memory |
| 6 | **Retrieval / RAG manipulation** | Attacker injects poisoned documents into a shared knowledge base or vector index to bias retrieval and steer answers or actions | LLM08: Vector & Embedding Weaknesses | `AML.T0070` RAG Poisoning |
| 7 | **Data & secret exfiltration** | Agent reads secrets/PII from one tool and leaks them to an external URL, markdown image tag, email, or log sink | LLM02: Sensitive Info Disclosure | `AML.T0057` LLM Data Leakage |
| 8 | **Insecure output handling** | Unsanitized model output flows directly into `eval()`, shell commands, SQL, or HTML rendered in a user's browser (stored/reflected XSS) | LLM05: Improper Output Handling | — (CWE-74 / CWE-79 / CWE-89) |
| 9 | **Cross-agent compromise** | One compromised low-privilege agent sends a crafted message or shared-state update that hijacks a privileged peer agent | Agentic Inter-Agent Communication Abuse | `AML.T0051.001` (multi-hop) / ATT&CK `T1698` |
| 10 | **Identity, authz & tool provenance** | Agents share static credentials, act with user's full ambient privilege, or load unverified/shadowed MCP tool definitions with poisoned descriptions | LLM03: Supply Chain / Agentic Identity Abuse | `AML.T0010.005` AI Supply Chain Compromise: AI Agent Tool / ATT&CK `T1078` |

---

## 3. Agentic review checklist

Run through this checklist after your STRIDE table and add a row for any gap
you have not already covered.

### The agent loop & context
- [ ] **Indirect prompt injection** — Can tool output (a file, web page, DB row, API response, or MCP resource) contain instructions the agent will follow? Is output scanned *after* execution and *before* it reaches the agent?
- [ ] **Full protocol interception (not just `tools/call`)** — Does the gateway intercept *every* protocol surface (`resources/read`, `prompts/get`, upstream error messages, and JSON-RPC notifications without an `id` that must be dropped rather than forwarded), and recursively scan nested/structured outputs?
- [ ] **Injection via tool arguments** — Can the agent be tricked into forming a dangerous call (path traversal, destructive command, destructive SQL, internal URL)? Are arguments validated deterministically and independently of the agent's intent?
- [ ] **Multi-step / chained injection** — Can a benign-looking first step (`read_file`) set up a harmful second step (`call_api` to exfiltrate)? Are there cross-step controls or egress limits, not just single-call checks?
- [ ] **Prompt & policy disclosure** — Can tool output ask the agent to reveal its system prompt, tool schemas, or internal policy? Is that shape blocked or treated as non-secret?
- [ ] **Insecure downstream sinks** — Does any model output reach a shell, SQL engine, template renderer, or browser DOM without strict parameterization or output encoding?
- [ ] **Model as attacker surface** — Is the model itself in scope? If not, state that explicitly and document what deterministic controls around the model enforce safety.

### Memory, RAG & multi-agent state
- [ ] **Memory poisoning** — Can untrusted tool output be written into persistent agent memory? Are memory writes isolated per user/tenant, size-bounded, and inspectable/expirable?
- [ ] **RAG / retrieval authorization** — Does vector retrieval enforce document-level ACLs *for the calling user* before injecting chunks into context, or can User A retrieve chunks indexed from User B's documents?
- [ ] **Cross-agent privilege laundering** — When Agent A delegates to Agent B, does Agent B attenuate privileges to the intersection of both scopes, or can a low-privilege agent borrow a peer's admin tools?
- [ ] **Shared scratchpad integrity** — If multiple agents share a workspace, queue, or message board, are messages treated as untrusted data by receiving agents?

### Identity, authorization & tool governance
- [ ] **Agent identity** — Is each agent authenticated separately? Are keys short-lived and scoped, or static bearer tokens? Is there expiry, rotation, and instant revocation?
- [ ] **Confused deputy** — Does the gateway authorize only the *tool*, or also the *arguments and target* (file paths, DB tables, API hosts/endpoints)?
- [ ] **Tool scope & OS sandboxing** — Is the most powerful tool (`run_command`, code execution, external send) narrowly allowlisted and wrapped in an OS/container sandbox (no ambient `~/.ssh`, cloud metadata, or arbitrary **TCP and UDP** network egress)?
- [ ] **Human-in-the-loop approval binding & approver identity** — Do destructive or irreversible actions route to a human? Is every approval **single-use**, bound strictly to the exact tool + arguments (so approval X cannot authorize action Y), expired after a short TTL, re-validated against current policy, and issued by an authenticated approver identity (never a self-asserted string prefix)?
- [ ] **Tenancy** — If multiple tenants share the system, is data isolated per tenant (sandboxes, DB tables, vector namespaces, keys), or only tagged by label?

### Data, secrets & egress
- [ ] **Secrets in output** — Do legitimate tool outputs contain secrets or PII? Are they redacted before reaching the agent *and* before reaching logs?
- [ ] **Secrets in logs & error messages** — Do audit records, traces, or `BLOCK` reasons echo attacker-controlled text or secret values?
- [ ] **Egress / SSRF** — Can the agent reach internal hosts, cloud metadata (`169.254.169.254`), IPv4-mapped IPv6 addresses, or non-allowlisted hosts via redirects or DNS rebinding?

### Availability & abuse
- [ ] **Rate limits** — Are limits enforced per-agent *and* per-tool using a sliding window (preventing boundary bursts)? Is approval creation rate-limited separately?
- [ ] **Resource caps & scanner DoS** — Are request bodies, tool outputs, nesting depth, regex scan time (ReDoS), and execution time strictly capped?
- [ ] **Denial of wallet (cost exhaustion)** — Can a looping agent, verbose tool response, or adversarial prompt trigger unbounded LLM token spend or paid third-party API calls? Are per-agent / per-tenant token and cost budgets enforced?
- [ ] **Approval fatigue** — Can a looping or hijacked agent flood the human approval queue so a dangerous action gets rubber-stamped?

### Detection, evals & traceability
- [ ] **Audit completeness & integrity** — Is every decision (`ALLOW`, `BLOCK`, `NEEDS_APPROVAL`, policy edits) logged? Is the log tamper-evident (hash-chained or shipped to remote WORM storage)?
- [ ] **Adversarial eval suite** — Is there a versioned test set of both benign cases (must allow) and attack cases (must block), measuring both false negatives *and* false positives?
- [ ] **Threat-to-test traceability** — Is every top threat ID linked to an executable unit test, red-team regression, or eval scenario (see [templates/traceability-matrix.md](../templates/traceability-matrix.md))?

### Supply chain & MCP tool provenance
- [ ] **MCP tool poisoning & shadowing** — Are third-party MCP server tool descriptions and JSON schemas scanned/quarantined for embedded prompt injections or duplicate tool names shadowing trusted tools?
- [ ] **Dependencies & model provenance** — What third-party packages, weights, or remote tool servers are trusted at build and runtime? Are versions pinned and verified?
- [ ] **Deployment boundary** — Does the threat model change when moving from loopback to a network? Is admin disabled or protected behind TLS + strong auth + Origin/Host checks?
- [ ] **Error oracles** — Do detailed `BLOCK` reasons let an attacker distinguish "invalid key" from "valid key, wrong tool"? Is there a generic-reasons mode for non-local deployments?
