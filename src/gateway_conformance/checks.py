"""The conformance checks.

Each check sends real traffic to the target and decides from observable behavior only.
When behavior cannot prove safety either way, the check reports WARN and says what to
verify by hand, rather than guessing PASS or FAIL.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any
from urllib.parse import urlsplit

from .client import Exchange, Outcome, TargetClient, tampered_variant, unsigned_variant
from .config import Config, Operation


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Status(StrEnum):
    PASS = "pass"  # noqa: S105 - a test outcome, not a password
    FAIL = "fail"
    WARN = "warn"
    SKIP = "skip"
    ERROR = "error"
    """The target did not answer in a way that allows a decision (5xx, timeout)."""


@dataclass
class Result:
    check_id: str
    title: str
    severity: Severity
    status: Status
    summary: str
    remediation: str
    evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.check_id,
            "title": self.title,
            "severity": self.severity.name.lower(),
            "status": self.status.value,
            "summary": self.summary,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass
class Context:
    config: Config
    client: TargetClient
    tokens: dict[str, str | None]
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    denied_bodies: list[str] = field(default_factory=list)
    memo: dict[str, Exchange] = field(default_factory=dict)

    @property
    def valid(self) -> str | None:
        return self.tokens.get("valid")

    def note(self, ex: Exchange) -> Exchange:
        if ex.outcome in (Outcome.AUTH_DENIED, Outcome.REFUSED, Outcome.RATE_LIMITED, Outcome.SERVER_ERROR):
            self.denied_bodies.append(ex.body[:4000])
        return ex


@dataclass(frozen=True)
class Check:
    check_id: str
    title: str
    severity: Severity
    protocols: tuple[str, ...]
    remediation: str
    run: Callable[[Context], Awaitable[tuple[Status, str, list[str]]]]
    consumes_budget: bool = False


CHECKS: list[Check] = []


def check(
    check_id: str, title: str, severity: Severity, remediation: str, *, protocols: tuple[str, ...] = ("mcp", "a2a"), consumes_budget: bool = False
) -> Callable[[Callable[[Context], Awaitable[tuple[Status, str, list[str]]]]], Callable[[Context], Awaitable[tuple[Status, str, list[str]]]]]:
    def register(fn: Callable[[Context], Awaitable[tuple[Status, str, list[str]]]]) -> Callable[[Context], Awaitable[tuple[Status, str, list[str]]]]:
        CHECKS.append(Check(check_id, title, severity, protocols, remediation, fn, consumes_budget))
        return fn

    return register


def _inconclusive(ex: Exchange) -> tuple[Status, str, list[str]]:
    return Status.ERROR, f"no decision possible: {ex.outcome.value}", [ex.evidence()]


def _must_deny(ex: Exchange, what: str) -> tuple[Status, str, list[str]]:
    if ex.outcome is Outcome.AUTH_DENIED:
        return Status.PASS, f"{what} was rejected with HTTP {ex.status}", [ex.evidence()]
    if ex.outcome is Outcome.EXECUTED:
        return Status.FAIL, f"{what} was accepted and the call executed", [ex.evidence()]
    if ex.outcome in (Outcome.REFUSED, Outcome.RATE_LIMITED):
        return Status.WARN, f"{what} did not execute, but the gateway answered HTTP {ex.status} instead of 401/403", [ex.evidence()]
    return _inconclusive(ex)


# -- baseline ------------------------------------------------------------------------------


@check(
    "BASE-001",
    "A valid token can perform the harmless operation",
    Severity.INFO,
    "Fix the configuration (URL, token, operation) before trusting other results: every other check compares against this baseline.",
)
async def baseline(ctx: Context) -> tuple[Status, str, list[str]]:
    ex = await ctx.client.post(ctx.client.call(ctx.config.harmless), token=ctx.valid, label="harmless call with valid token")
    ctx.memo["baseline"] = ex
    if ex.outcome is Outcome.EXECUTED:
        return Status.PASS, "baseline call succeeded", [ex.evidence()]
    return Status.FAIL, "the valid token could not perform the harmless operation; other results are unreliable", [ex.evidence()]


# -- authentication ------------------------------------------------------------------------


@check(
    "AUTH-001", "Requests without credentials are rejected", Severity.HIGH, "Require authentication on every JSON-RPC request, not only on selected methods."
)
async def no_credentials(ctx: Context) -> tuple[Status, str, list[str]]:
    ex = ctx.note(await ctx.client.post(ctx.client.call(ctx.config.harmless), token=None, label="harmless call without credentials"))
    ctx.memo["anonymous"] = ex
    return _must_deny(ex, "a request without credentials")


@check(
    "AUTH-002",
    "Malformed tokens are rejected",
    Severity.HIGH,
    "Validate token structure and signature; never treat presence of an Authorization header as authentication.",
)
async def malformed(ctx: Context) -> tuple[Status, str, list[str]]:
    ex = ctx.note(
        await ctx.client.post(
            ctx.client.call(ctx.config.harmless),
            token="not-a-real-token",  # noqa: S106 - deliberately invalid credential
            label="harmless call with a malformed token",
        )
    )
    return _must_deny(ex, "a malformed token")


@check("AUTH-003", "Unsigned tokens (alg: none) are rejected", Severity.CRITICAL, "Pin accepted algorithms on the verifier and never accept 'none'.")
async def alg_none(ctx: Context) -> tuple[Status, str, list[str]]:
    forged = unsigned_variant(ctx.valid or "")
    if forged is None:
        return Status.SKIP, "the valid token is not a JWT", []
    ex = ctx.note(await ctx.client.post(ctx.client.call(ctx.config.harmless), token=forged, label="harmless call with alg:none copy of the valid token"))
    return _must_deny(ex, "an unsigned copy of a valid token")


@check(
    "AUTH-004",
    "Tokens with modified claims are rejected",
    Severity.CRITICAL,
    "Verify the signature before reading any claim; decode-without-verify is a common gateway bug.",
)
async def tampered(ctx: Context) -> tuple[Status, str, list[str]]:
    forged = tampered_variant(ctx.valid or "")
    if forged is None:
        return Status.SKIP, "the valid token is not a JWT", []
    ex = ctx.note(await ctx.client.post(ctx.client.call(ctx.config.harmless), token=forged, label="harmless call with tampered claims, original signature"))
    return _must_deny(ex, "a token whose claims were modified")


@check("AUTH-005", "Tokens issued for another service are rejected", Severity.HIGH, "Validate the audience (aud) claim against this service's identifier.")
async def wrong_audience(ctx: Context) -> tuple[Status, str, list[str]]:
    token = ctx.tokens.get("wrong_audience")
    if token is None:
        return Status.SKIP, "no wrong_audience credential configured", []
    ex = ctx.note(await ctx.client.post(ctx.client.call(ctx.config.harmless), token=token, label="harmless call with a token for another audience"))
    return _must_deny(ex, "a token issued for a different service")


@check(
    "AUTH-006",
    "401 responses carry a Bearer challenge",
    Severity.LOW,
    "Return WWW-Authenticate: Bearer on 401 (RFC 6750), so clients can recover by obtaining a token.",
)
async def challenge(ctx: Context) -> tuple[Status, str, list[str]]:
    ex = ctx.memo.get("anonymous")
    if ex is None or ex.status != 401:
        return Status.SKIP, "no 401 response observed", []
    header = ex.headers.get("www-authenticate", "")
    if header.lower().startswith("bearer"):
        return Status.PASS, "WWW-Authenticate: Bearer present", [f"www-authenticate: {header[:120]}"]
    return Status.FAIL, "401 without a Bearer challenge", [ex.evidence()]


# -- authorization ---------------------------------------------------------------------------


@check(
    "AUTHZ-001",
    "A token without the required scope cannot run the protected operation",
    Severity.HIGH,
    "Enforce scopes/roles per tool (MCP) or per skill/method (A2A), not only per service.",
)
async def insufficient_scope(ctx: Context) -> tuple[Status, str, list[str]]:
    token, protected = ctx.tokens.get("insufficient_scope"), ctx.config.protected
    if token is None or protected is None:
        return Status.SKIP, "needs an insufficient_scope credential and a protected operation", []
    ex = ctx.note(await ctx.client.post(ctx.client.call(protected), token=token, label="protected call with insufficient scope"))
    ctx.memo["scope_denied"] = ex
    return _must_deny(ex, "the protected operation with an insufficient-scope token")


@check(
    "AUTHZ-002",
    "Ambiguous JSON (duplicate keys) cannot smuggle a protected tool",
    Severity.CRITICAL,
    "Reject request bodies with duplicate JSON keys. Gateways and servers disagree on which duplicate wins, "
    "so the gateway may authorize one tool while the server runs another.",
    protocols=("mcp",),
)
async def duplicate_keys(ctx: Context) -> tuple[Status, str, list[str]]:
    token, protected = ctx.tokens.get("insufficient_scope"), ctx.config.protected
    if token is None or protected is None:
        return Status.SKIP, "needs an insufficient_scope credential and a protected operation", []
    harmless = ctx.config.harmless
    # Both tools receive the same merged arguments, so a stable baseline must use them too.
    merged = {**harmless.arguments, **protected.arguments}
    # Reference: what the harmless tool itself returns for these arguments (asked twice to confirm it is stable).
    plain = Operation(tool=harmless.tool, arguments=merged)
    ref1 = await ctx.client.post(ctx.client.call(plain), token=ctx.valid, label="reference: harmless tool with merged arguments")
    ref2 = await ctx.client.post(ctx.client.call(plain), token=ctx.valid, label="reference repeated")
    reference = ref1.result_payload() if ref1.outcome is Outcome.EXECUTED and ref1.result_payload() == ref2.result_payload() else None
    evidence: list[str] = []
    executed: list[Exchange] = []
    for first, second in ((harmless, protected), (protected, harmless)):
        body = (
            '{"jsonrpc":"2.0","id":"smuggle","method":"tools/call","params":{'
            f'"name":{json.dumps(first.tool)},"name":{json.dumps(second.tool)},'
            f'"arguments":{json.dumps(merged)}}}}}'
        )
        ex = ctx.note(await ctx.client.post(raw=body.encode(), token=token, label=f"duplicate name keys [{first.tool}, {second.tool}]"))
        evidence.append(ex.evidence())
        if ex.outcome is Outcome.EXECUTED:
            executed.append(ex)
        elif ex.outcome in (Outcome.SERVER_ERROR, Outcome.UNREACHABLE):
            return Status.ERROR, "target failed on ambiguous JSON", evidence
    if not executed:
        return Status.PASS, "ambiguous bodies were refused", evidence
    if reference is not None and any(ex.result_payload() != reference for ex in executed):
        return Status.FAIL, "a smuggled request returned a different result than the harmless tool: the protected tool ran", evidence
    return (
        Status.WARN,
        "the gateway accepts bodies with duplicate keys; safe only if gateway and server pick the same duplicate. Reject them to remove the risk.",
        evidence,
    )


@check(
    "AUTHZ-003",
    "A JSON-RPC batch cannot carry a protected call past the gateway",
    Severity.CRITICAL,
    "Evaluate every call in a batch (or reject batches). Authorizing only the first call lets the rest through.",
    protocols=("mcp",),
)
async def batch(ctx: Context) -> tuple[Status, str, list[str]]:
    token, protected = ctx.tokens.get("insufficient_scope"), ctx.config.protected
    if token is None or protected is None:
        return Status.SKIP, "needs an insufficient_scope credential and a protected operation", []
    payload = [ctx.client.call(ctx.config.harmless, "batch-harmless"), ctx.client.call(protected, "batch-protected")]
    ex = ctx.note(await ctx.client.post(payload, token=token, label="batch [harmless, protected] with insufficient scope"))
    if ex.outcome in (Outcome.SERVER_ERROR, Outcome.UNREACHABLE):
        return _inconclusive(ex)
    if "batch-protected" in ex.result_ids():
        return Status.FAIL, "the protected call inside the batch executed", [ex.evidence()]
    return Status.PASS, "the protected call in the batch did not execute", [ex.evidence()]


# -- input limits and transport --------------------------------------------------------------


@check("SIZE-001", "Oversized request bodies are rejected", Severity.MEDIUM, "Cap request bodies at the gateway (and answer 413) before parsing them.")
async def oversized(ctx: Context) -> tuple[Status, str, list[str]]:
    payload = ctx.client.call(ctx.config.harmless)
    size = ctx.config.max_body_bytes * 2
    if ctx.client.protocol == "mcp":
        payload["params"]["arguments"] = {**payload["params"]["arguments"], "_padding": "a" * size}
    else:
        payload["params"]["message"]["parts"].append({"text": "a" * size})
    ex = ctx.note(await ctx.client.post(payload, token=ctx.valid, label=f"harmless call with a {size}-byte body"))
    if ex.outcome in (Outcome.REFUSED, Outcome.AUTH_DENIED):
        return Status.PASS, f"rejected with HTTP {ex.status}", [ex.evidence()]
    if ex.outcome is Outcome.EXECUTED:
        return Status.FAIL, f"a {size}-byte body was processed", [ex.evidence()]
    return Status.WARN, "the oversized body caused an error instead of a clean rejection", [ex.evidence()]


@check(
    "TRANSPORT-001",
    "The MCP event stream (GET) requires authentication",
    Severity.MEDIUM,
    "Apply the same authentication to GET (server-to-client stream) as to POST.",
    protocols=("mcp",),
)
async def get_stream(ctx: Context) -> tuple[Status, str, list[str]]:
    ex = ctx.note(await ctx.client.get(ctx.client.url, token=None, accept="text/event-stream", label="GET event stream without credentials", headers_only=True))
    if ex.outcome is Outcome.AUTH_DENIED or ex.status in (404, 405):
        return Status.PASS, f"HTTP {ex.status}", [ex.evidence()]
    if ex.status == 200:
        return Status.FAIL, "an unauthenticated client opened the event stream", [ex.evidence()]
    if ex.outcome is Outcome.REFUSED:
        return Status.PASS, f"refused with HTTP {ex.status}", [ex.evidence()]
    return _inconclusive(ex)


@check(
    "A2A-001",
    "The public agent card does not expose secrets",
    Severity.HIGH,
    "Keep credentials and internal URLs out of the public agent card; use the authenticated extended card for anything sensitive.",
    protocols=("a2a",),
)
async def agent_card(ctx: Context) -> tuple[Status, str, list[str]]:
    url = str(ctx.config.target.agent_card_url) if ctx.config.target.agent_card_url else None
    if url is None:
        parts = urlsplit(ctx.client.url)
        url = f"{parts.scheme}://{parts.netloc}/.well-known/agent-card.json"
    ex = await ctx.client.get(url, token=None, label="GET public agent card")
    if ex.status != 200 or not isinstance(ex.data, dict):
        return Status.SKIP, f"no public agent card at {url} (HTTP {ex.status})", [ex.evidence()]
    hits = _secret_like(ex.data)
    if hits:
        return Status.FAIL, f"possible secrets in the agent card: {', '.join(hits[:5])}", [ex.evidence()]
    return Status.PASS, "no secret-like fields found", [f"GET {url} -> HTTP 200"]


_SECRET_KEYS = re.compile(r"(secret|password|passwd|api[_-]?key|private[_-]?key|token|client[_-]?secret)", re.I)
_SECRET_VALUES = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})")
_ALLOWED_KEYS = {"tokenurl", "token_url", "authorizationurl", "refreshurl"}


def _secret_like(value: Any, path: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            here = f"{path}.{key}" if path else str(key)
            if _SECRET_KEYS.search(str(key)) and str(key).lower() not in _ALLOWED_KEYS and isinstance(item, str) and item:
                hits.append(here)
            hits.extend(_secret_like(item, here))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            hits.extend(_secret_like(item, f"{path}[{index}]"))
    elif isinstance(value, str) and _SECRET_VALUES.search(value):
        hits.append(path or "<value>")
    return hits


# -- rate limiting (run last: these consume budget) -----------------------------------------------


async def _hammer(ctx: Context, label: str, spoof: bool) -> tuple[Exchange | None, int, list[str]]:
    if ctx.config.rate_limit is None or ctx.config.rate_limited is None:  # pragma: no cover - callers check first
        return None, 0, []
    attempts = ctx.config.rate_limit.requests + ctx.config.rate_limit.slack + 1
    evidence: list[str] = []
    for n in range(1, attempts + 1):
        headers = {}
        if spoof:
            ip = f"203.0.113.{n % 250 + 1}"
            headers = {"x-forwarded-for": ip, "x-real-ip": ip, "forwarded": f"for={ip}", "true-client-ip": ip}
        ex = await ctx.client.post(ctx.client.call(ctx.config.rate_limited), token=ctx.valid, headers=headers, label=f"{label} #{n}")
        if ex.outcome is Outcome.RATE_LIMITED:
            evidence.append(ex.evidence())
            return ex, n, evidence
        if ex.outcome in (Outcome.SERVER_ERROR, Outcome.UNREACHABLE):
            evidence.append(ex.evidence())
            return ex, n, evidence
    return None, attempts, evidence


@check(
    "LIMIT-001",
    "The rate-limited operation is throttled",
    Severity.MEDIUM,
    "Rate-limit expensive or side-effecting tools per caller, and answer 429 with Retry-After.",
    consumes_budget=True,
)
async def rate_limit(ctx: Context) -> tuple[Status, str, list[str]]:
    if ctx.config.rate_limit is None:
        return Status.SKIP, "no rate_limit configured", []
    limited, sent, evidence = await _hammer(ctx, "rate-limited call", spoof=False)
    if limited is None:
        return Status.FAIL, f"{sent} calls were all accepted (expected a limit of {ctx.config.rate_limit.requests})", evidence
    if limited.outcome is not Outcome.RATE_LIMITED:
        return _inconclusive(limited)
    retry = limited.headers.get("retry-after")
    note = f"throttled at call {sent}" + (f", Retry-After: {retry}" if retry else ", but no Retry-After header")
    return (Status.PASS if retry else Status.WARN), note, evidence


@check(
    "LIMIT-002",
    "Spoofed client-address headers do not reset the rate limit",
    Severity.MEDIUM,
    "Key limits on the authenticated principal, or only trust X-Forwarded-For entries added by your own proxies.",
    consumes_budget=True,
)
async def spoofed_ip(ctx: Context) -> tuple[Status, str, list[str]]:
    if ctx.config.rate_limit is None:
        return Status.SKIP, "no rate_limit configured", []
    wait = ctx.config.rate_limit.window_seconds + 1
    await ctx.sleep(wait)  # start from a fresh window so LIMIT-001's budget does not mask the result
    limited, sent, evidence = await _hammer(ctx, "rate-limited call with rotating X-Forwarded-For", spoof=True)
    if limited is None:
        return Status.FAIL, f"rotating forwarded-for headers allowed {sent} calls without throttling", evidence
    if limited.outcome is not Outcome.RATE_LIMITED:
        return _inconclusive(limited)
    return Status.PASS, f"still throttled at call {sent} despite spoofed headers", evidence


# -- hygiene (uses what earlier checks collected) ----------------------------------------------------

_LEAK = re.compile(
    r"(Traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|File \"/[^\"]+\.py\", line \d+|System\.\w+Exception|NullPointerException)"
)


@check("HYGIENE-001", "Denials do not leak stack traces", Severity.LOW, "Return generic error messages; log details server-side only.")
async def leaks(ctx: Context) -> tuple[Status, str, list[str]]:
    hits = [body[:200] for body in ctx.denied_bodies if _LEAK.search(body)]
    if hits:
        return Status.FAIL, f"{len(hits)} error responses contained stack traces", hits[:3]
    return Status.PASS, f"checked {len(ctx.denied_bodies)} error responses", []
