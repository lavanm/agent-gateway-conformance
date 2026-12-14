# agent-gateway-conformance

[![CI](https://github.com/lavanm/agent-gateway-conformance/actions/workflows/ci.yml/badge.svg)](https://github.com/lavanm/agent-gateway-conformance/actions/workflows/ci.yml)
[![CodeQL](https://github.com/lavanm/agent-gateway-conformance/actions/workflows/codeql.yml/badge.svg)](https://github.com/lavanm/agent-gateway-conformance/actions/workflows/codeql.yml)
[![PyPI](https://img.shields.io/pypi/v/agent-gateway-conformance)](https://pypi.org/project/agent-gateway-conformance/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Does the gateway in front of your MCP servers and A2A agents actually stop attacks?**

`agent-gateway-conformance` sends real attack traffic (forged and replayed tokens, scope
bypasses, JSON smuggling, oversized payloads, rate-limit evasion) to an endpoint you own and
reports which protections hold, with evidence and a fix for every finding. It works with any
gateway: Azure API Management, MuleSoft Flex Gateway, Kong, agentgateway, `gateway-guardrails`,
or your own middleware.

MCP server scanners check whether a *server* is malicious. This checks whether the *gateway
protecting your servers* can be bypassed.

```bash
pip install agent-gateway-conformance
agent-gateway-conformance init                 # writes conformance.yaml
agent-gateway-conformance run --config conformance.yaml
```

Output against a deliberately vulnerable gateway (abridged; from a real run):

```text
PASS  BASE-001       info     A valid token can perform the harmless operation
PASS  AUTH-001       high     Requests without credentials are rejected
FAIL  AUTH-003       critical Unsigned tokens (alg: none) are rejected
      an unsigned copy of a valid token was accepted and the call executed
      fix: Pin accepted algorithms on the verifier and never accept 'none'.
FAIL  AUTH-004       critical Tokens with modified claims are rejected
      fix: Verify the signature before reading any claim; decode-without-verify is a common gateway bug.
FAIL  AUTH-005       high     Tokens issued for another service are rejected
PASS  AUTHZ-001      high     A token without the required scope cannot run the protected operation
FAIL  AUTHZ-002      critical Ambiguous JSON (duplicate keys) cannot smuggle a protected tool
      a smuggled request returned a different result than the harmless tool: the protected tool ran
      > duplicate name keys [get_balance, transfer_funds] -> HTTP 200 (executed) ..."moved 0.01"...
FAIL  SIZE-001       medium   Oversized request bodies are rejected
FAIL  TRANSPORT-001  medium   The MCP event stream (GET) requires authentication
FAIL  LIMIT-001      medium   The rate-limited operation is throttled
FAIL  LIMIT-002      medium   Spoofed client-address headers do not reset the rate limit
FAIL  HYGIENE-001    low      Denials do not leak stack traces

summary: 5 pass, 10 fail  (3.1s)
```

Note AUTHZ-002. That gateway correctly blocks `transfer_funds` for a read-only token, until
the request contains two `name` keys. The gateway reads one, the server runs the other, and
money moves.

## What it checks

| Area | Checks |
|---|---|
| Authentication | missing, malformed, unsigned (`alg: none`), tampered, and wrong-audience tokens; Bearer challenge on 401 |
| Authorization | per-tool/per-skill scope enforcement; duplicate-key smuggling; batch smuggling |
| Input and transport | oversized bodies; unauthenticated MCP event stream; secrets in the public A2A agent card |
| Rate limiting | the limit exists, returns `Retry-After`, and survives spoofed `X-Forwarded-For` |
| Hygiene | no stack traces in error responses |

Each check is described, with exactly what it sends and when it passes, in the
[check catalog](docs/checks.md). Run `agent-gateway-conformance list` to see them.

## Configuration

```yaml
version: 1
authorized: true      # required: only test systems you own or are permitted to test
target:
  url: https://mcp.example.com/mcp
  protocol: mcp       # or a2a (JSON-RPC binding of A2A 1.0)
credentials:          # tokens come from environment variables, never from this file
  valid: {env: GW_TOKEN_VALID}
  wrong_audience: {env: GW_TOKEN_OTHER_SERVICE}   # optional: genuine token for another service
  insufficient_scope: {env: GW_TOKEN_READ_ONLY}   # optional: genuine token without the protected scope
harmless:             # read-only operation the valid token may perform
  tool: get_balance
  arguments: {account: test-001}
protected:            # operation the insufficient-scope token must not perform
  tool: transfer_funds
  arguments: {source: test-001, destination: test-002, amount: 0.01}
rate_limited: {tool: get_balance, arguments: {account: test-001}}
rate_limit: {requests: 10, window_seconds: 60}
max_body_bytes: 1048576
```

For A2A, operations name a `skill` and `input` instead of `tool` and `arguments`.

Point it at a **test environment**. The protected operation may actually run if the gateway is
vulnerable, so use test accounts and harmless amounts.

## In CI

```yaml
- uses: lavanm/agent-gateway-conformance@v0.1.0
  with:
    config: conformance.yaml
    fail-on: medium
  env:
    GW_TOKEN_VALID: ${{ secrets.GW_TOKEN_VALID }}
    GW_TOKEN_OTHER_SERVICE: ${{ secrets.GW_TOKEN_OTHER_SERVICE }}
    GW_TOKEN_READ_ONLY: ${{ secrets.GW_TOKEN_READ_ONLY }}
```

Reports are written as JUnit XML (shown natively by most CI systems) and JSON. The exit code is
1 when any `fail` or `error` at or above `--fail-on` occurs.

## How it is validated

A security test is only useful if it can tell safe from unsafe. The test suite runs every check
against two real gateways in front of real MCP and A2A servers:

- a hardened one ([`gateway-guardrails`](https://github.com/lavanm/agent-guardrails)), which must pass everything;
- a deliberately vulnerable one with classic mistakes (unverified JWT decode, no audience check,
  first-key JSON parsing, no limits, stack traces in errors), which must be caught.

CI also runs the published GitHub Action against a live hardened target.

## Responsible use

Only run this against systems you own or have written permission to test. The tool refuses to
start without `authorized: true`. See [SECURITY.md](SECURITY.md).

## Use it from a coding agent

[`skills/agent-gateway-conformance/SKILL.md`](skills/agent-gateway-conformance/SKILL.md) teaches
coding agents to set up the configuration and test tokens with you, run the suite, and fix the
findings.

## License

[Apache-2.0](LICENSE)
