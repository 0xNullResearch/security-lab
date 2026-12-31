from __future__ import annotations

import json
import random
from email.message import Message

from tools.findings_baseline import SEVERITY_ORDER
from tools.header_checks import evaluate_headers
from tools.http_headers_audit import AuditResult
from tools.rule_registry import RULES
from tools.summary_report import render_summary

ALPHABET = "abcXYZ019 ;,='\"\\/_-+()[]{}:*\t²٠\u00a0\u2028\u2029\u200b\u2603\ud83d\ude00"


def random_value(rng: random.Random) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randrange(0, 513)))


def test_header_parsers_and_reports_survive_deterministic_hostile_inputs() -> None:
    rng = random.Random(0x0E11)
    for index in range(400):
        headers = Message()
        for name in (
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "Set-Cookie",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Access-Control-Allow-Origin",
            "Access-Control-Allow-Credentials",
            "Server",
        ):
            if rng.choice((True, False)):
                headers[name] = random_value(rng)
        if rng.choice((True, False)):
            headers.add_header("Content-Security-Policy", random_value(rng))
        if rng.choice((True, False)):
            headers.add_header("Set-Cookie", random_value(rng))
        scheme = "https" if index % 2 else "http"
        target = f"{scheme}://fuzz.example/path"

        findings = evaluate_headers(target, 200, headers)
        result = AuditResult(target, target, 200, findings)
        summary = render_summary(result)

        assert isinstance(summary, str)
        json.dumps(result.to_dict(), ensure_ascii=False)
        for finding in findings:
            assert finding.rule in RULES
            assert finding.severity in SEVERITY_ORDER
            assert finding.title
            assert finding.remediation
