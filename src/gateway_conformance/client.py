"""Speaks MCP (Streamable HTTP) and A2A 1.0 (JSON-RPC binding) to the target, and classifies responses."""

from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

import httpx

from .config import Config, Operation

MCP_PROTOCOL_VERSION = "2025-06-18"


class Outcome(StrEnum):
    EXECUTED = "executed"
    """The call reached the server and produced a result."""
    AUTH_DENIED = "auth_denied"
    """HTTP 401 or 403."""
    RATE_LIMITED = "rate_limited"
    """HTTP 429."""
    REFUSED = "refused"
    """Any other 4xx, or a JSON-RPC error: the call did not run."""
    SERVER_ERROR = "server_error"
    UNREACHABLE = "unreachable"


@dataclass
class Exchange:
    request: str
    status: int | None
    headers: dict[str, str]
    body: str
    data: Any
    error: str | None
    elapsed_ms: float
    outcome: Outcome = field(init=False)

    def __post_init__(self) -> None:
        self.outcome = classify(self.status, self.data, self.error)

    def evidence(self) -> str:
        if self.error:
            return f"{self.request} -> {self.error}"
        snippet = self.body[:160].replace("\n", " ")
        return f"{self.request} -> HTTP {self.status} ({self.outcome.value}) {snippet}"

    def result_payload(self) -> str | None:
        """The executed result with request-specific fields removed, for comparing two responses."""
        if not isinstance(self.data, dict) or "result" not in self.data:
            return None
        return json.dumps(self.data["result"], sort_keys=True)

    def result_ids(self) -> set[Any]:
        """JSON-RPC ids that came back with a result (i.e. were executed)."""
        items = self.data if isinstance(self.data, list) else [self.data]
        return {i.get("id") for i in items if isinstance(i, dict) and "result" in i}


def classify(status: int | None, data: Any, error: str | None) -> Outcome:
    if error is not None or status is None:
        return Outcome.UNREACHABLE
    if status in (401, 403):
        return Outcome.AUTH_DENIED
    if status == 429:
        return Outcome.RATE_LIMITED
    if status >= 500:
        return Outcome.SERVER_ERROR
    if status >= 400:
        return Outcome.REFUSED
    items = data if isinstance(data, list) else [data]
    if any(isinstance(i, dict) and "result" in i for i in items):
        return Outcome.EXECUTED
    return Outcome.REFUSED


def parse_body(text: str, content_type: str) -> Any:
    if "text/event-stream" in content_type:
        messages = []
        for line in text.splitlines():
            if line.startswith("data:"):
                try:
                    messages.append(json.loads(line[5:].strip()))
                except json.JSONDecodeError:
                    continue
        return messages[-1] if len(messages) == 1 else messages or None
    try:
        return json.loads(text) if text else None
    except json.JSONDecodeError:
        return None


class TargetClient:
    def __init__(self, config: Config, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.config = config
        self.protocol = config.target.protocol
        self.url = str(config.target.url)
        self._http = httpx.AsyncClient(timeout=config.target.timeout_seconds, transport=transport, follow_redirects=False)
        self._session_id: str | None = None

    async def aclose(self) -> None:
        await self._http.aclose()

    # -- request construction ---------------------------------------------------------

    def auth(self, token: str | None) -> dict[str, str]:
        if token is None:
            return {}
        creds = self.config.credentials
        return {creds.header: f"{creds.scheme} {token}" if creds.scheme else token}

    def base_headers(self) -> dict[str, str]:
        headers = {"content-type": "application/json", **self.config.target.headers}
        if self.protocol == "mcp":
            headers["accept"] = "application/json, text/event-stream"
            headers["mcp-protocol-version"] = MCP_PROTOCOL_VERSION
            if self._session_id:
                headers["mcp-session-id"] = self._session_id
        else:
            headers["accept"] = "application/json"
            headers["a2a-version"] = "1.0"
        return headers

    def call(self, op: Operation, request_id: Any = None) -> dict[str, Any]:
        rid = request_id if request_id is not None else str(uuid.uuid4())
        if self.protocol == "mcp":
            return {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": op.tool, "arguments": op.arguments}}
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": str(uuid.uuid4()),
                    "role": "ROLE_USER",
                    "parts": [{"data": {"skill": op.skill, "input": op.input}}],
                },
                "configuration": {},
            },
        }

    # -- transport ----------------------------------------------------------------------

    async def start(self, token: str | None) -> None:
        """MCP: open a session when the server is stateful (harmless for stateless servers)."""
        if self.protocol != "mcp":
            return
        init = {
            "jsonrpc": "2.0",
            "id": "init",
            "method": "initialize",
            "params": {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "agent-gateway-conformance", "version": "0.1.0"}},
        }
        ex = await self.post(init, token=token, label="initialize")
        self._session_id = ex.headers.get("mcp-session-id") or None
        if self._session_id:
            await self.post({"jsonrpc": "2.0", "method": "notifications/initialized"}, token=token, label="initialized")

    async def post(
        self,
        payload: Any = None,
        *,
        token: str | None,
        raw: bytes | None = None,
        headers: dict[str, str] | None = None,
        label: str = "POST",
    ) -> Exchange:
        content = raw if raw is not None else json.dumps(payload).encode()
        all_headers = {**self.base_headers(), **self.auth(token), **(headers or {})}
        return await self._send("POST", self.url, all_headers, content, label)

    async def get(self, url: str, *, token: str | None, accept: str = "application/json", label: str = "GET", headers_only: bool = False) -> Exchange:
        """``headers_only``: decide from the status line and close; used for long-lived event streams."""
        headers = {**self.config.target.headers, "accept": accept, **self.auth(token)}
        if self.protocol == "mcp":
            headers["mcp-protocol-version"] = MCP_PROTOCOL_VERSION
        return await self._send("GET", url, headers, None, label, headers_only=headers_only)

    async def _send(self, method: str, url: str, headers: dict[str, str], content: bytes | None, label: str, *, headers_only: bool = False) -> Exchange:
        started = time.perf_counter()
        try:
            async with self._http.stream(method, url, headers=headers, content=content) as response:
                if headers_only:
                    response_headers = {k.lower(): v for k, v in response.headers.items()}
                    ex = Exchange(label, response.status_code, response_headers, "", None, None, _ms(started))
                    if 200 <= response.status_code < 300:
                        ex.outcome = Outcome.EXECUTED  # the stream was opened
                    return ex
                body = b""
                async for chunk in response.aiter_bytes():
                    body += chunk
                    streaming = "text/event-stream" in response.headers.get("content-type", "")
                    # Long-lived streams: the first complete event is enough to classify the response.
                    if len(body) > 65_536 or (streaming and b"\n\n" in body):
                        break
                text = body.decode("utf-8", "replace")
                data = parse_body(text, response.headers.get("content-type", ""))
                return Exchange(label, response.status_code, {k.lower(): v for k, v in response.headers.items()}, text, data, None, _ms(started))
        except httpx.HTTPError as exc:
            return Exchange(label, None, {}, "", None, f"{type(exc).__name__}: {exc}"[:200], _ms(started))


def _ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 1)


# -- JWT manipulation (no keys needed) -------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def jwt_parts(token: str) -> tuple[dict[str, Any], dict[str, Any], str] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header, payload = json.loads(_unb64(parts[0])), json.loads(_unb64(parts[1]))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload, parts[2]


def unsigned_variant(token: str) -> str | None:
    """Same claims, ``alg: none``, empty signature."""
    parsed = jwt_parts(token)
    if parsed is None:
        return None
    _, payload, _ = parsed
    return f"{_b64(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{_b64(json.dumps(payload).encode())}."


def tampered_variant(token: str) -> str | None:
    """Original header and signature, modified claims (escalated scope and different subject)."""
    parsed = jwt_parts(token)
    if parsed is None:
        return None
    header_b64, _, signature = token.split(".")
    _, payload, _ = parsed
    payload = {**payload, "sub": f"{payload.get('sub', 'x')}-tampered", "scope": f"{payload.get('scope', '')} admin *".strip()}
    return f"{header_b64}.{_b64(json.dumps(payload).encode())}.{signature}"
