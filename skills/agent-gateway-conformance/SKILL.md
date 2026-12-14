---
name: agent-gateway-conformance
description: Test whether the gateway in front of an MCP server or A2A agent actually blocks forged and replayed tokens, scope bypasses, JSON smuggling, oversized payloads, and rate-limit evasion, then fix what fails. Use when someone wants to verify or harden authentication, authorization, or rate limiting for MCP or A2A endpoints.
---

# Running agent-gateway-conformance

## 1. Confirm authorization first

Ask whether the person owns the target or has written permission to test it. Do not run the
suite against third-party systems. Prefer a test or staging environment: if the gateway is
vulnerable, the protected operation may really execute.

## 2. Gather what the configuration needs

- **Target URL and protocol**: MCP Streamable HTTP endpoint (often `/mcp`) or A2A JSON-RPC
  endpoint (A2A 1.0).
- **A harmless operation**: a read-only tool (MCP) or skill (A2A) the normal token may call.
  A deterministic one (same answer every time) lets AUTHZ-002 prove smuggling instead of warning.
- **A protected operation**: a write tool the read-only token must not call. Use test data and
  harmless amounts.
- **Tokens**, from the person's identity provider, put in environment variables:
  `GW_TOKEN_VALID` (allowed), `GW_TOKEN_READ_ONLY` (same service, missing the write scope),
  `GW_TOKEN_OTHER_SERVICE` (genuine token whose audience is another service). Never write
  tokens into the config file or the conversation.
- **The rate limit** the gateway is supposed to enforce, if any.

`pip install agent-gateway-conformance && agent-gateway-conformance init` writes a template.

## 3. Run

```bash
agent-gateway-conformance run --config conformance.yaml --json report.json --junit report.xml
```

If `BASE-001` fails, the configuration is wrong (URL, token, tool name): fix that before
interpreting anything else.

## 4. Fix findings

Each result has a `fix:` line. Common fixes:

| Finding | Fix |
|---|---|
| AUTH-003 / AUTH-004 | Verify JWT signatures with pinned algorithms before reading claims. |
| AUTH-005 | Check `aud` against this service's identifier. |
| AUTHZ-001 / AUTHZ-003 | Authorize each tool call (every element of a batch), not the service as a whole. |
| AUTHZ-002 fail or warn | Reject JSON bodies with duplicate keys at the gateway. |
| SIZE-001 | Cap request size at the gateway (413). |
| TRANSPORT-001 | Authenticate GET (event stream) like POST. |
| LIMIT-001 / LIMIT-002 | Rate-limit per authenticated principal; only trust forwarded-for headers added by your own proxies. |

For a Python ASGI server, `gateway-guardrails` (`GuardrailMiddleware`) addresses all of these;
it can also import Azure APIM and MuleSoft policies. Re-run the suite after each fix.

## 5. Keep it in CI

Add the GitHub Action (`lavanm/agent-gateway-conformance`) to the deployment pipeline of the
test environment, with tokens from CI secrets and `fail-on: medium` or stricter.
