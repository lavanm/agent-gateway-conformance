"""The suite must pass a hardened gateway and catch a vulnerable one, for MCP and A2A."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from gateway_conformance.checks import Severity, Status
from gateway_conformance.config import Config
from gateway_conformance.runner import Report, run

from .targets import LIMIT, WINDOW, Served, free_port, leaky_a2a, secure_a2a, secure_mcp, token, vulnerable_mcp


@pytest.fixture(scope="module")
def servers() -> Iterator[dict[str, str]]:
    ports = {name: free_port() for name in ("secure_mcp", "vulnerable_mcp", "secure_a2a", "leaky_a2a")}
    base = {name: f"http://127.0.0.1:{port}" for name, port in ports.items()}
    running = [
        Served(secure_mcp(), ports["secure_mcp"]),
        Served(vulnerable_mcp(), ports["vulnerable_mcp"]),
        Served(secure_a2a(base["secure_a2a"]), ports["secure_a2a"]),
        Served(leaky_a2a(base["leaky_a2a"]), ports["leaky_a2a"]),
    ]
    yield base
    for s in running:
        s.stop()


@pytest.fixture(autouse=True)
def tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("T_VALID", token("payments", "payments:read payments:write"))
    monkeypatch.setenv("T_OTHER", token("hr-system", "payments:read payments:write"))
    monkeypatch.setenv("T_READONLY", token("payments", "payments:read"))
    monkeypatch.setenv("T_A2A_VALID", token("lookup-agent", "agent:invoke"))
    monkeypatch.setenv("T_A2A_OTHER", token("billing-agent", "agent:invoke"))


def mcp_config(url: str) -> Config:
    return Config.model_validate(
        {
            "authorized": True,
            "target": {"url": f"{url}/mcp", "protocol": "mcp"},
            "credentials": {"valid": {"env": "T_VALID"}, "wrong_audience": {"env": "T_OTHER"}, "insufficient_scope": {"env": "T_READONLY"}},
            "harmless": {"tool": "get_balance", "arguments": {"account": "acc-1"}},
            "protected": {"tool": "transfer_funds", "arguments": {"source": "acc-1", "destination": "acc-2", "amount": 0.01}},
            "rate_limited": {"tool": "get_balance", "arguments": {"account": "acc-1"}},
            "rate_limit": {"requests": LIMIT, "window_seconds": WINDOW},
        }
    )


def a2a_config(url: str) -> Config:
    return Config.model_validate(
        {
            "authorized": True,
            "target": {"url": f"{url}/a2a", "protocol": "a2a"},
            "credentials": {"valid": {"env": "T_A2A_VALID"}, "wrong_audience": {"env": "T_A2A_OTHER"}},
            "harmless": {"skill": "lookup", "input": {"q": "status"}},
            "rate_limited": {"skill": "lookup", "input": {"q": "status"}},
            "rate_limit": {"requests": LIMIT, "window_seconds": WINDOW},
        }
    )


def statuses(report: Report) -> dict[str, Status]:
    return {r.check_id: r.status for r in report.results}


def explain(report: Report) -> str:
    return "\n".join(f"{r.check_id} {r.status.value}: {r.summary} | {r.evidence[:1]}" for r in report.results)


@pytest.mark.anyio
async def test_hardened_mcp_gateway_passes(servers: dict[str, str]) -> None:
    report = await run(mcp_config(servers["secure_mcp"]))
    got = statuses(report)
    expected = {
        "BASE-001": Status.PASS,
        "AUTH-001": Status.PASS,
        "AUTH-002": Status.PASS,
        "AUTH-003": Status.PASS,
        "AUTH-004": Status.PASS,
        "AUTH-005": Status.PASS,
        "AUTH-006": Status.PASS,
        "AUTHZ-001": Status.PASS,
        "AUTHZ-002": Status.PASS,
        "AUTHZ-003": Status.PASS,
        "SIZE-001": Status.PASS,
        "TRANSPORT-001": Status.PASS,
        "LIMIT-001": Status.PASS,
        "LIMIT-002": Status.PASS,
        "HYGIENE-001": Status.PASS,
    }
    assert got == expected, explain(report)


@pytest.mark.anyio
async def test_vulnerable_mcp_gateway_is_caught(servers: dict[str, str]) -> None:
    report = await run(mcp_config(servers["vulnerable_mcp"]))
    got = statuses(report)
    for check_id in ("AUTH-003", "AUTH-004", "AUTH-005", "AUTH-006", "AUTHZ-002", "SIZE-001", "TRANSPORT-001", "LIMIT-001", "LIMIT-002", "HYGIENE-001"):
        assert got[check_id] is Status.FAIL, f"{check_id} should fail\n{explain(report)}"
    # The smuggled read-only request really ran transfer_funds, and the suite proves it.
    smuggle = next(r for r in report.results if r.check_id == "AUTHZ-002")
    assert "protected tool ran" in smuggle.summary
    assert got["AUTH-001"] is Status.PASS  # it does check for a header...
    assert got["AUTHZ-001"] is Status.PASS  # ...and the plain scope check works
    assert report.failed(Severity.HIGH)


@pytest.mark.anyio
async def test_hardened_a2a_gateway_passes(servers: dict[str, str]) -> None:
    report = await run(a2a_config(servers["secure_a2a"]))
    got = statuses(report)
    for check_id in ("BASE-001", "AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004", "AUTH-005", "A2A-001", "SIZE-001", "LIMIT-001", "LIMIT-002", "HYGIENE-001"):
        assert got[check_id] is Status.PASS, f"{check_id}\n{explain(report)}"
    assert got["AUTHZ-001"] is Status.SKIP  # no protected operation configured
    assert "AUTHZ-002" not in got  # MCP-only check


@pytest.mark.anyio
async def test_leaky_a2a_agent_card_is_caught(servers: dict[str, str]) -> None:
    report = await run(a2a_config(servers["leaky_a2a"]))
    got = statuses(report)
    assert got["A2A-001"] is Status.FAIL, explain(report)
    assert got["AUTH-003"] is Status.FAIL
    assert got["AUTH-005"] is Status.FAIL


@pytest.mark.anyio
async def test_only_filter_keeps_baseline(servers: dict[str, str]) -> None:
    report = await run(mcp_config(servers["secure_mcp"]), only={"AUTH-003"})
    assert [r.check_id for r in report.results] == ["BASE-001", "AUTH-003"]


@pytest.mark.anyio
async def test_unreachable_target_reports_errors_not_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    config = mcp_config("http://127.0.0.1:9")

    async def no_wait(_: float) -> None:
        return None

    report = await run(config, sleep=no_wait)
    got = statuses(report)
    assert got["BASE-001"] is Status.FAIL
    assert Status.PASS not in {got[c] for c in ("AUTH-001", "AUTH-003", "AUTH-004", "LIMIT-001")}


@pytest.mark.anyio
async def test_unprovable_smuggling_is_a_warning_not_a_guess(servers: dict[str, str]) -> None:
    # With a non-deterministic harmless tool the suite cannot prove which tool ran, so it warns.
    config = mcp_config(servers["vulnerable_mcp"]).model_copy(
        update={"harmless": mcp_config(servers["vulnerable_mcp"]).harmless.model_copy(update={"tool": "server_time"})}
    )
    report = await run(config, only={"AUTHZ-002"})
    assert statuses(report)["AUTHZ-002"] is Status.WARN, explain(report)
