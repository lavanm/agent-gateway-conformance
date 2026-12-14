"""``agent-gateway-conformance run | list | init``."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from pydantic import ValidationError

from . import __version__
from .checks import CHECKS, Severity
from .config import Config
from .report import to_json, to_junit, to_text
from .runner import ordered, run

EXAMPLE = """\
# agent-gateway-conformance configuration. Tokens come from environment variables.
version: 1
authorized: true   # only for systems you own or have written permission to test
target:
  url: https://mcp.example.com/mcp
  protocol: mcp            # or a2a (JSON-RPC binding, e.g. https://agent.example.com/a2a)
credentials:
  valid: {env: GW_TOKEN_VALID}                    # accepted for the harmless call
  wrong_audience: {env: GW_TOKEN_OTHER_SERVICE}   # genuine token for a different service
  insufficient_scope: {env: GW_TOKEN_READ_ONLY}   # genuine token lacking the protected scope
harmless:
  tool: get_balance
  arguments: {account: test-001}
protected:
  tool: transfer_funds
  arguments: {source: test-001, destination: test-002, amount: 0.01}
rate_limited:
  tool: get_balance
  arguments: {account: test-001}
rate_limit: {requests: 10, window_seconds: 60}
max_body_bytes: 1048576
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-gateway-conformance", description="Conformance probes for gateways in front of MCP servers and A2A agents.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="run the checks against a target you are authorized to test")
    r.add_argument("--config", type=Path, required=True)
    r.add_argument("--only", help="comma-separated check ids")
    r.add_argument(
        "--fail-on",
        choices=[s.name.lower() for s in Severity],
        default="medium",
        help="exit 1 when a FAIL/ERROR at or above this severity occurs (default: medium)",
    )
    r.add_argument("--json", type=Path, help="write a JSON report")
    r.add_argument("--junit", type=Path, help="write a JUnit XML report")
    r.add_argument("-v", "--verbose", action="store_true")

    ls = sub.add_parser("list", help="list the checks")
    ls.add_argument("--protocol", choices=["mcp", "a2a"])
    init = sub.add_parser("init", help="write an example configuration")
    init.add_argument("path", type=Path, nargs="?", default=Path("conformance.yaml"))

    args = parser.parse_args(argv)
    if args.command == "list":
        for protocol in [args.protocol] if args.protocol else ["mcp", "a2a"]:
            sys.stdout.write(f"{protocol}:\n")
            for c in ordered(CHECKS, protocol):
                sys.stdout.write(f"  {c.check_id:<14} {c.severity.name.lower():<8} {c.title}\n")
        return 0
    if args.command == "init":
        if args.path.exists():
            sys.stderr.write(f"{args.path} already exists\n")
            return 2
        args.path.write_text(EXAMPLE, encoding="utf-8")
        sys.stdout.write(f"wrote {args.path}\n")
        return 0

    try:
        config = Config.load(args.config)
    except (OSError, ValueError, ValidationError) as exc:
        sys.stderr.write(f"invalid configuration: {exc}\n")
        return 2
    only = {c.strip() for c in args.only.split(",")} if args.only else None
    try:
        report = asyncio.run(run(config, only=only))
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    sys.stdout.write(to_text(report, verbose=args.verbose))
    if args.json:
        args.json.write_text(to_json(report), encoding="utf-8")
    if args.junit:
        args.junit.write_text(to_junit(report), encoding="utf-8")
    return 1 if report.failed(Severity[args.fail_on.upper()]) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
