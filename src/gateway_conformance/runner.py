"""Runs the checks in a safe order and collects results."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import httpx

from .checks import CHECKS, Check, Context, Result, Severity, Status
from .client import TargetClient
from .config import Config


@dataclass
class Report:
    target: str
    protocol: str
    results: list[Result]
    started_at: float
    duration_s: float
    meta: dict[str, str] = field(default_factory=dict)

    def failed(self, threshold: Severity) -> list[Result]:
        return [r for r in self.results if r.status in (Status.FAIL, Status.ERROR) and r.severity >= threshold]

    def counts(self) -> dict[str, int]:
        return {s.value: sum(1 for r in self.results if r.status is s) for s in Status}


def ordered(checks: list[Check], protocol: str) -> list[Check]:
    """Baseline first, budget-consuming rate-limit probes near the end, hygiene last."""
    applicable = [c for c in checks if protocol in c.protocols]
    first = [c for c in applicable if not c.consumes_budget and not c.check_id.startswith("HYGIENE")]
    budget = [c for c in applicable if c.consumes_budget]
    last = [c for c in applicable if c.check_id.startswith("HYGIENE")]
    return first + budget + last


async def run(
    config: Config,
    *,
    only: set[str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> Report:
    tokens = {
        "valid": config.credentials.valid.resolve(),
        "wrong_audience": config.credentials.wrong_audience.resolve() if config.credentials.wrong_audience else None,
        "insufficient_scope": config.credentials.insufficient_scope.resolve() if config.credentials.insufficient_scope else None,
    }
    if tokens["valid"] is None:
        raise ValueError(f"environment variable {config.credentials.valid.env} (valid credential) is empty")
    client = TargetClient(config, transport=transport)
    started = time.time()
    results: list[Result] = []
    try:
        await client.start(tokens["valid"])
        ctx = Context(config, client, tokens, sleep=sleep)
        for chk in ordered(CHECKS, config.target.protocol):
            if only and chk.check_id not in only and chk.check_id != "BASE-001":
                continue
            try:
                status, summary, evidence = await chk.run(ctx)
            except Exception as exc:  # a bug in a check must not hide the other results
                status, summary, evidence = Status.ERROR, f"check crashed: {type(exc).__name__}: {exc}", []
            results.append(Result(chk.check_id, chk.title, chk.severity, status, summary, chk.remediation, evidence))
    finally:
        await client.aclose()
    return Report(str(config.target.url), config.target.protocol, results, started, round(time.time() - started, 2))
