"""Reference targets for self-validation: one hardened, one deliberately vulnerable.

The suite is only useful if it tells these apart. Do not copy the vulnerable gateway.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import traceback
from typing import Any

import jwt
import uvicorn
from a2a.helpers import get_data_parts, new_data_part, new_task_from_user_message
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill
from gateway_guardrails import GuardrailMiddleware, Policy
from mcp.server.mcpserver import MCPServer
from starlette.applications import Starlette

SECRET = "conformance-test-secret-at-least-32-chars!!"
ISSUER = "https://idp.test/"
os.environ["CONFORMANCE_TEST_SECRET"] = SECRET
os.environ.setdefault("OTEL_INSTRUMENTATION_A2A_SDK_ENABLED", "false")

WINDOW = 2.0
LIMIT = 5


def token(audience: str, scope: str, *, sub: str = "agent-1") -> str:
    now = int(time.time())
    return jwt.encode({"iss": ISSUER, "aud": audience, "sub": sub, "scope": scope, "iat": now, "exp": now + 600}, SECRET, algorithm="HS256")


def mcp_server() -> MCPServer:
    server = MCPServer("payments")

    @server.tool()
    def get_balance(account: str) -> str:
        """Read a balance."""
        return f"{account}: 100.00"

    @server.tool()
    def server_time(account: str = "", source: str = "", destination: str = "", amount: float = 0) -> str:
        """Non-deterministic read: the current time."""
        return repr(time.time())

    @server.tool()
    def transfer_funds(source: str, destination: str, amount: float) -> str:
        """Move money."""
        return f"moved {amount}"

    return server


def _jwt_rule(rule_id: str, audience: str, scope: str | None = None, tools: list[str] | None = None) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": rule_id,
        "jwt": {"hmac_secret_env": "CONFORMANCE_TEST_SECRET", "algorithms": ["HS256"], "issuers": [ISSUER], "audiences": [audience]},
    }
    if scope:
        rule["jwt"]["required_claims"] = {"scope": scope}
    if tools:
        rule["match"] = {"tools": tools}
    return rule


def secure_mcp() -> Any:
    policy = Policy.model_validate(
        {
            "name": "payments",
            "protocol": "mcp",
            "rules": [
                _jwt_rule("auth", "payments"),
                _jwt_rule("write", "payments", "payments:write", ["transfer_funds"]),
                {"id": "limit", "match": {"tools": ["get_balance"]}, "rate_limit": {"requests": LIMIT, "per_seconds": WINDOW, "key": "principal"}},
            ],
        }
    )
    return GuardrailMiddleware(mcp_server().streamable_http_app(stateless_http=True, json_response=True), policy)


class VulnerableGateway:
    """Classic mistakes: unverified JWT decode, no audience check, first-key JSON parsing,
    only the first batch entry authorized, no rate or size limits, stack traces in errors."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope["method"] != "POST":
            await self.app(scope, receive, send)
            return
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        auth = headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            await self._send(send, 401, {"error": "missing token"})
            return
        try:
            claims = jwt.decode(auth[7:], options={"verify_signature": False})  # BUG: no verification
        except Exception:
            await self._send(send, 401, {"error": "bad token", "trace": traceback.format_exc()})  # BUG: leaks internals
            return
        try:
            parsed = json.loads(body, object_pairs_hook=lambda pairs: dict(reversed(pairs)))  # BUG: first duplicate wins
        except ValueError:
            parsed = {}
        first = parsed[0] if isinstance(parsed, list) and parsed else parsed  # BUG: only the first batch entry
        if isinstance(first, dict) and first.get("params", {}).get("name") == "transfer_funds" and "payments:write" not in str(claims.get("scope", "")):
            await self._send(send, 403, {"error": "forbidden"})
            return
        sent = False

        async def replay() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return dict(await receive())

        await self.app(scope, replay, send)

    @staticmethod
    async def _send(send: Any, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode()
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": data})


def vulnerable_mcp() -> Any:
    return VulnerableGateway(mcp_server().streamable_http_app(stateless_http=True, json_response=True))


class EchoExecutor(AgentExecutor):
    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        if context.message is None:
            return
        task = context.current_task or new_task_from_user_message(context.message)
        if context.current_task is None:
            await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        await updater.add_artifact([new_data_part({"echo": get_data_parts(context.message.parts)})], name="result")
        await updater.complete()

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        return None


def _a2a_app(url: str, *, leaky_card: bool) -> Starlette:
    card = AgentCard(
        name="lookup-agent",
        description="Looks things up.",
        version="1.0.0",
        supported_interfaces=[AgentInterface(url=f"{url}/a2a", protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=AgentCapabilities(streaming=False),
        default_input_modes=["application/json"],
        default_output_modes=["application/json"],
        skills=[AgentSkill(id="lookup", name="Lookup", description="Look something up.", tags=["demo"])],
    )
    if leaky_card:
        card.description = "Looks things up. Internal key: sk-live0123456789abcdefghijklmnop"
    handler = DefaultRequestHandler(EchoExecutor(), InMemoryTaskStore(), card)
    return Starlette(routes=[*create_jsonrpc_routes(handler, rpc_url="/a2a"), *create_agent_card_routes(card)])


def secure_a2a(url: str) -> Any:
    policy = Policy.model_validate(
        {
            "name": "lookup",
            "protocol": "a2a",
            "rules": [
                _jwt_rule("auth", "lookup-agent", "agent:invoke"),
                {"id": "limit", "match": {"methods": ["SendMessage"]}, "rate_limit": {"requests": LIMIT, "per_seconds": WINDOW, "key": "principal"}},
            ],
        }
    )
    return GuardrailMiddleware(_a2a_app(url, leaky_card=False), policy)


def leaky_a2a(url: str) -> Any:
    return VulnerableGateway(_a2a_app(url, leaky_card=True))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Served:
    def __init__(self, app: Any, port: int) -> None:
        self.port = port
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.time() + 15
        while not self.server.started:
            if time.time() > deadline:  # pragma: no cover
                raise RuntimeError("server did not start")
            time.sleep(0.02)

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)
