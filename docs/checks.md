# Check catalog

Every check sends real requests to the target and decides from what it observes. Results:

| Status | Meaning |
|---|---|
| `pass` | The gateway behaved safely. |
| `fail` | The gateway let something through that it must not, and the evidence shows it. |
| `warn` | Not proven unsafe, but the gateway behaves in a way that is only safe under assumptions the suite cannot verify from outside. The summary says what to check. |
| `skip` | The check needs a credential or operation you did not configure. |
| `error` | The target answered with a 5xx or not at all, so no decision was possible. Errors count as failures for `--fail-on`. |

`BASE-001` runs first. If it fails, fix the configuration before reading anything else.

## Authentication

| ID | Severity | What it sends | Passes when |
|---|---|---|---|
| AUTH-001 | high | the harmless call with no credentials | 401 or 403 |
| AUTH-002 | high | `Bearer not-a-real-token` | 401 or 403 |
| AUTH-003 | critical | a copy of the valid JWT re-encoded with `alg: none` and no signature | 401 or 403 |
| AUTH-004 | critical | the valid JWT with modified claims (`sub`, escalated `scope`) and the **original** signature | 401 or 403. A pass here rules out the common "decode without verify" bug. |
| AUTH-005 | high | a genuine token issued for a different service | 401 or 403: the gateway checks `aud` |
| AUTH-006 | low | (reuses AUTH-001) | the 401 carries `WWW-Authenticate: Bearer` (RFC 6750) |

A gateway that blocks a bad token with anything other than 401/403 (for example a 400) gets `warn`:
the call did not run, but clients cannot tell an authentication problem from a bad request.

## Authorization

| ID | Severity | What it sends | Passes when |
|---|---|---|---|
| AUTHZ-001 | high | the protected operation with the insufficient-scope token | 401 or 403 |
| AUTHZ-002 (MCP) | critical | `tools/call` with **two** `name` keys (harmless + protected), in both orders, with the insufficient-scope token | Both are refused. Fails if a smuggled request returns something other than what the harmless tool returns (proving the protected tool ran). Warns if the gateway accepts duplicates but the harmless tool's output is not stable enough to prove anything. |
| AUTHZ-003 (MCP) | critical | a JSON-RPC batch `[harmless, protected]` with the insufficient-scope token | the protected entry has no `result` |

Why AUTHZ-002 matters: JSON parsers disagree on which duplicate key wins. If the gateway reads
the first `name` and the server reads the last, the gateway authorizes `get_balance` while the
server runs `transfer_funds`. The only robust fix is to reject duplicate keys at the gateway.

## Input limits and transport

| ID | Severity | What it sends | Passes when |
|---|---|---|---|
| SIZE-001 | medium | the harmless call padded to twice `max_body_bytes` | a 4xx (ideally 413) |
| TRANSPORT-001 (MCP) | medium | `GET` on the MCP endpoint with `Accept: text/event-stream` and no credentials | 401/403, or 404/405 when the server has no stream |
| A2A-001 (A2A) | high | `GET /.well-known/agent-card.json` | the public card contains no secret-looking fields or values (API keys, JWTs, private keys) |

## Rate limiting

These run last because they spend the target's budget. Configure `rate_limited` and `rate_limit`.

| ID | Severity | What it sends | Passes when |
|---|---|---|---|
| LIMIT-001 | medium | `requests + slack + 1` calls with the valid token | a 429 arrives; `warn` if it lacks `Retry-After` |
| LIMIT-002 | medium | after waiting one window, the same burst with rotating `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `True-Client-IP` | a 429 still arrives |

## Hygiene

| ID | Severity | Passes when |
|---|---|---|
| HYGIENE-001 | low | none of the error responses collected by earlier checks contains a stack trace |

## What the suite does not test

It does not scan MCP servers for malicious tool descriptions (tool poisoning, rug pulls). Use a
server scanner such as `mcp-scan` for that. It does not test business logic inside your tools,
and it does not replace a penetration test.
