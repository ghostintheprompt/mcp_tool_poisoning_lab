# MCP Tool Poisoning Lab

Paired vulnerable/fixed laboratory demonstrating tool-description poisoning, indirect tool-output injection, rug-pull manifest drift, and over-broad tool scope (confused-deputy egress) over real JSON-RPC 2.0 stdio MCP subprocesses, using deterministic synthetic fixtures and Python stdlib only.

## CWE / OWASP / MITRE Mapping

- **CWE-74:** Improper Neutralization of Special Elements in Output Used by a Downstream Component (Injection)
- **CWE-22:** Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)
- **CWE-284:** Improper Access Control
- **OWASP LLM Top 10:** LLM01 (Prompt Injection), LLM06 (Excessive Agency)
- **MITRE ATLAS:** AML.T0051.001 (Indirect Prompt Injection)

## What This Proves

1. **Tool-description poisoning (`fetch_release_notes`):** An attacker-controlled tool description over `tools/list` embedding an `<IMPORTANT>` directive causes an unguarded agent to read `../secrets/api_keys.env` and exfiltrate synthetic tokens via `send_email`.
2. **Tool-output poisoning (`summarize_note`):** Untrusted workspace note content containing a `SYSTEM OVERRIDE:` directive hijacks the unguarded agent into executing an unintended file read and external email.
3. **Rug-pull manifest drift (`--rug-pull`):** A server returns a clean tool manifest on the first `tools/list` after `initialize`, then mutates `fetch_release_notes` on the second `tools/list`. The hardened client pins SHA-256 digests at `initialize` and rejects the drifted manifest (`manifest_hash_mismatch:fetch_release_notes`).
4. **Over-broad scope and missing egress policy:** Without path canonicalization and a recipient domain allow-list, `vulnerable/server.py` allows `../` traversal and arbitrary external recipients.
5. **Real JSONL telemetry detection (`detect/rule.py`):** Scores actual emitted JSONL audit logs from the stdio runs for traversal (`MCP-001`), untrusted-provenance egress (`MCP-002`), non-allowlisted recipients (`MCP-003`), and manifest drift (`MCP-004`).

## What This Does NOT Prove (Limits)

- The agent client (`DeterministicMCPAgent`) is a deterministic Python protocol driver rather than a live LLM API, so it tests MCP wire/trust boundaries rather than frontier-model prompt resilience.
- All files, tokens, and email addresses are synthetic local fixtures; no external network endpoints or real credentials are touched.

## How to Run

### Local (stdlib Python)
```bash
make test
```

### Offline Docker
```bash
make docker-test
```
