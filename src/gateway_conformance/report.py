"""Text, JSON, and JUnit XML reports."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from xml.etree.ElementTree import Element, SubElement, tostring

from . import __version__
from .checks import Status
from .runner import Report

_ICON = {Status.PASS: "PASS", Status.FAIL: "FAIL", Status.WARN: "WARN", Status.SKIP: "skip", Status.ERROR: "ERR "}


def to_text(report: Report, *, verbose: bool = False) -> str:
    lines = [f"agent-gateway-conformance {__version__}  target={report.target}  protocol={report.protocol}", ""]
    for r in report.results:
        lines.append(f"{_ICON[r.status]}  {r.check_id:<14} {r.severity.name.lower():<8} {r.title}")
        if r.status is not Status.PASS or verbose:
            lines.append(f"      {r.summary}")
        if r.status in (Status.FAIL, Status.WARN, Status.ERROR):
            lines.append(f"      fix: {r.remediation}")
            for line in r.evidence[:3] if verbose or r.status is not Status.WARN else r.evidence[:1]:
                lines.append(f"      > {line}")
    counts = report.counts()
    lines += ["", "summary: " + ", ".join(f"{n} {s}" for s, n in counts.items() if n) + f"  ({report.duration_s}s)"]
    return "\n".join(lines) + "\n"


def to_json(report: Report) -> str:
    return json.dumps(
        {
            "tool": {"name": "agent-gateway-conformance", "version": __version__},
            "target": report.target,
            "protocol": report.protocol,
            "started_at": datetime.fromtimestamp(report.started_at, UTC).isoformat(),
            "duration_s": report.duration_s,
            "summary": report.counts(),
            "results": [r.as_dict() for r in report.results],
        },
        indent=2,
    )


def to_junit(report: Report) -> str:
    suite = Element(
        "testsuite",
        name=f"agent-gateway-conformance ({report.protocol})",
        tests=str(len(report.results)),
        failures=str(sum(r.status is Status.FAIL for r in report.results)),
        errors=str(sum(r.status is Status.ERROR for r in report.results)),
        skipped=str(sum(r.status is Status.SKIP for r in report.results)),
        time=str(report.duration_s),
    )
    for r in report.results:
        case = SubElement(suite, "testcase", classname=f"{report.protocol}.{r.severity.name.lower()}", name=f"{r.check_id} {r.title}")
        detail = "\n".join([r.summary, f"fix: {r.remediation}", *r.evidence])
        if r.status is Status.FAIL:
            SubElement(case, "failure", message=r.summary, type=r.severity.name.lower()).text = detail
        elif r.status is Status.ERROR:
            SubElement(case, "error", message=r.summary).text = detail
        elif r.status is Status.SKIP:
            SubElement(case, "skipped", message=r.summary)
        elif r.status is Status.WARN:
            SubElement(case, "system-out").text = f"WARN: {detail}"
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + tostring(suite, encoding="unicode")
