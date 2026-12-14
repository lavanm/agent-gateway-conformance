from __future__ import annotations

import json
from pathlib import Path
from xml.etree import ElementTree

import pytest
from pydantic import ValidationError

from gateway_conformance.checks import CHECKS, Result, Severity, Status, _secret_like
from gateway_conformance.cli import EXAMPLE, main
from gateway_conformance.client import Outcome, classify, jwt_parts, parse_body, tampered_variant, unsigned_variant
from gateway_conformance.config import Config
from gateway_conformance.report import to_json, to_junit, to_text
from gateway_conformance.runner import Report, ordered

from .targets import token

BASE = {
    "authorized": True,
    "target": {"url": "https://mcp.example.com/mcp", "protocol": "mcp"},
    "credentials": {"valid": {"env": "X"}},
    "harmless": {"tool": "t"},
}


def test_config_requires_authorization_and_consistent_operations() -> None:
    assert Config.model_validate(BASE).target.protocol == "mcp"
    with pytest.raises(ValidationError, match="authorized"):
        Config.model_validate({**BASE, "authorized": False})
    with pytest.raises(ValidationError, match="tool name"):
        Config.model_validate({**BASE, "harmless": {"skill": "s"}})
    with pytest.raises(ValidationError, match="skill"):
        Config.model_validate({**BASE, "target": {"url": "https://a/a2a", "protocol": "a2a"}})
    with pytest.raises(ValidationError, match="together"):
        Config.model_validate({**BASE, "rate_limited": {"tool": "t"}})
    with pytest.raises(ValidationError):
        Config.model_validate({**BASE, "credentials": {"valid": {"env": "not valid!"}}})


def test_example_config_is_valid(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(EXAMPLE)
    config = Config.load(path)
    assert config.protected is not None and config.protected.tool == "transfer_funds"


@pytest.mark.parametrize(
    ("status", "data", "error", "expected"),
    [
        (None, None, "ConnectError", Outcome.UNREACHABLE),
        (401, None, None, Outcome.AUTH_DENIED),
        (403, None, None, Outcome.AUTH_DENIED),
        (429, None, None, Outcome.RATE_LIMITED),
        (503, None, None, Outcome.SERVER_ERROR),
        (413, None, None, Outcome.REFUSED),
        (200, {"jsonrpc": "2.0", "id": 1, "error": {"code": -1}}, None, Outcome.REFUSED),
        (200, {"jsonrpc": "2.0", "id": 1, "result": {}}, None, Outcome.EXECUTED),
        (200, [{"id": 1, "error": {}}, {"id": 2, "result": {}}], None, Outcome.EXECUTED),
    ],
)
def test_classify(status: int | None, data: object, error: str | None, expected: Outcome) -> None:
    assert classify(status, data, error) is expected


def test_parse_sse_and_json() -> None:
    sse = 'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\n'
    assert parse_body(sse, "text/event-stream")["result"] == {}
    assert parse_body("not json", "application/json") is None
    assert parse_body("", "application/json") is None


def test_jwt_variants_keep_or_strip_signatures() -> None:
    original = token("payments", "read")
    header, _payload, signature = jwt_parts(original)  # type: ignore[misc]
    unsigned = unsigned_variant(original)
    assert unsigned is not None and unsigned.endswith(".")
    assert jwt_parts(unsigned)[0]["alg"] == "none"  # type: ignore[index]
    tampered = tampered_variant(original)
    assert tampered is not None
    t_header, t_payload, t_sig = jwt_parts(tampered)  # type: ignore[misc]
    assert t_sig == signature and t_header == header
    assert t_payload["sub"].endswith("-tampered") and "admin" in t_payload["scope"]
    assert unsigned_variant("opaque-token") is None
    assert tampered_variant("a.b") is None
    assert jwt_parts("a.%%%.c") is None


def test_secret_detection() -> None:
    card = {"name": "x", "securitySchemes": {"oauth": {"flows": {"clientCredentials": {"tokenUrl": "https://idp/token"}}}}}
    assert _secret_like(card) == []
    assert _secret_like({"apiKey": "abc"}) == ["apiKey"]
    assert _secret_like({"notes": ["see sk-live0123456789abcdefghijklmnop"]}) == ["notes[0]"]
    assert _secret_like({"k": "-----BEGIN RSA PRIVATE KEY-----"}) == ["k"]


def test_check_catalog_is_well_formed() -> None:
    ids = [c.check_id for c in CHECKS]
    assert len(ids) == len(set(ids))
    mcp = [c.check_id for c in ordered(CHECKS, "mcp")]
    assert mcp[0] == "BASE-001" and mcp[-1] == "HYGIENE-001"
    assert mcp.index("LIMIT-001") > mcp.index("SIZE-001")
    assert "A2A-001" not in mcp and "AUTHZ-002" not in [c.check_id for c in ordered(CHECKS, "a2a")]


def sample_report() -> Report:
    return Report(
        "https://mcp.example.com/mcp",
        "mcp",
        [
            Result("AUTH-003", "Unsigned tokens are rejected", Severity.CRITICAL, Status.FAIL, "accepted", "pin algorithms", ["POST -> HTTP 200"]),
            Result("AUTHZ-002", "Duplicate keys", Severity.CRITICAL, Status.WARN, "accepts duplicates", "reject them", ["a", "b"]),
            Result("AUTH-005", "Audience", Severity.HIGH, Status.SKIP, "no credential", "validate aud"),
            Result("LIMIT-001", "Rate limit", Severity.MEDIUM, Status.ERROR, "timeout", "limit", []),
            Result("AUTH-001", "No creds", Severity.HIGH, Status.PASS, "rejected", "require auth"),
        ],
        0.0,
        1.5,
    )


def test_reports() -> None:
    report = sample_report()
    text = to_text(report)
    assert "FAIL  AUTH-003" in text and "fix: pin algorithms" in text and "summary: 1 pass, 1 fail, 1 warn, 1 skip, 1 error" in text
    data = json.loads(to_json(report))
    assert data["summary"]["fail"] == 1 and data["results"][0]["severity"] == "critical"
    suite = ElementTree.fromstring(to_junit(report).split("\n", 1)[1])  # noqa: S314 - parsing our own output
    assert suite.attrib["failures"] == "1" and suite.attrib["errors"] == "1" and suite.attrib["skipped"] == "1"
    assert [r.check_id for r in report.failed(Severity.HIGH)] == ["AUTH-003"]
    assert {r.check_id for r in report.failed(Severity.MEDIUM)} == {"AUTH-003", "LIMIT-001"}


def test_cli_list_init_and_bad_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list", "--protocol", "a2a"]) == 0
    assert "A2A-001" in capsys.readouterr().out
    target = tmp_path / "conformance.yaml"
    assert main(["init", str(target)]) == 0
    assert main(["init", str(target)]) == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("authorized: false\n")
    assert main(["run", "--config", str(bad)]) == 2
    assert "invalid configuration" in capsys.readouterr().err


def test_cli_run_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from .targets import Served, free_port, secure_mcp

    port = free_port()
    server = Served(secure_mcp(), port)
    try:
        monkeypatch.setenv("T_VALID", token("payments", "payments:read payments:write"))
        config = tmp_path / "c.yaml"
        config.write_text(
            f"""authorized: true
target: {{url: "http://127.0.0.1:{port}/mcp", protocol: mcp}}
credentials: {{valid: {{env: T_VALID}}}}
harmless: {{tool: get_balance, arguments: {{account: a}}}}
"""
        )
        out_json, out_xml = tmp_path / "r.json", tmp_path / "r.xml"
        code = main(["run", "--config", str(config), "--json", str(out_json), "--junit", str(out_xml), "--only", "AUTH-003,AUTH-004"])
        assert code == 0, capsys.readouterr().out
        assert json.loads(out_json.read_text())["summary"]["pass"] == 3
        assert out_xml.read_text().startswith("<?xml")
        monkeypatch.delenv("T_VALID")
        assert main(["run", "--config", str(config)]) == 2
    finally:
        server.stop()
