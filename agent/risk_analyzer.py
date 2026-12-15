"""Static security risk analysis for submitted source code.

Heuristic, offline analysis. It makes no claim about who wrote the code;
authorship always comes from the declared scenario and generation events.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

SEVERITY_WEIGHTS = {"HIGH": 40, "MEDIUM": 15, "LOW": 5}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: str
    title: str
    explanation: str
    recommendation: str
    pattern: re.Pattern[str]
    redact: bool = False
    line_scoped: bool = True


RULES: list[Rule] = [
    Rule(
        rule_id="CP001",
        category="secrets",
        severity="HIGH",
        title="Hardcoded credential or secret",
        explanation="A credential, API key, token or private key material appears to be embedded in source code.",
        recommendation="Move secrets to environment variables or a secret manager and rotate the exposed value.",
        pattern=re.compile(
            r"""(?ix)
            (?:api[_-]?key|secret|password|passwd|pwd|access[_-]?token|auth[_-]?token|private[_-]?key)
            \s*[:=]\s*["'][^"'\s]{6,}["']
            | \bAKIA[0-9A-Z]{16}\b
            | -----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----
            """
        ),
        redact=True,
    ),
    Rule(
        rule_id="CP002",
        category="code_execution",
        severity="HIGH",
        title="Dynamic code execution with eval/exec",
        explanation="eval() or exec() executes arbitrary code strings and can turn untrusted input into code execution.",
        recommendation="Replace dynamic evaluation with explicit parsing or a safe allow-list dispatch.",
        pattern=re.compile(r"\b(?:eval|exec)\s*\("),
    ),
    Rule(
        rule_id="CP003",
        category="command_injection",
        severity="HIGH",
        title="Shell command execution with shell interpreter",
        explanation="os.system() or subprocess with shell=True passes strings through a shell and is vulnerable to command injection.",
        recommendation="Use argument lists with subprocess and shell=False, and validate any external input.",
        pattern=re.compile(
            r"(?:\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^\n]*shell\s*=\s*True)"
        ),
    ),
    Rule(
        rule_id="CP004",
        category="deserialization",
        severity="HIGH",
        title="Unsafe deserialization",
        explanation="pickle/marshal/yaml.load can execute arbitrary code while parsing untrusted data.",
        recommendation="Use JSON or yaml.safe_load and never deserialize untrusted input with unsafe loaders.",
        pattern=re.compile(
            r"(?:\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\byaml\.load\s*\((?!.*(?:SafeLoader|safe_load)))"
        ),
    ),
    Rule(
        rule_id="CP005",
        category="injection",
        severity="HIGH",
        title="SQL query built from interpolated input",
        explanation="Building SQL with f-strings or string concatenation can allow SQL injection.",
        recommendation="Use parameterized queries with placeholders.",
        pattern=re.compile(
            r"""(?ix)
            (?:execute|executemany)\s*\(\s*f["'][^"']*(?:select|insert|update|delete)
            | (?:cursor|conn|connection)\.execute\s*\([^\n]*(?:%\s*\(|"\s*\+|'\s*\+)
            """
        ),
    ),
    Rule(
        rule_id="CP101",
        category="crypto",
        severity="MEDIUM",
        title="Weak hash algorithm (MD5/SHA-1)",
        explanation="MD5 and SHA-1 are collision-prone and unsuitable for integrity or password hashing.",
        recommendation="Use SHA-256+ for integrity and a memory-hard password hash (bcrypt/argon2) for passwords.",
        pattern=re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
    ),
    Rule(
        rule_id="CP102",
        category="tls",
        severity="MEDIUM",
        title="TLS certificate verification disabled",
        explanation="Disabling TLS verification exposes network traffic to interception.",
        recommendation="Enable certificate verification and configure a trusted CA bundle instead.",
        pattern=re.compile(r"\bverify\s*=\s*False\b"),
    ),
    Rule(
        rule_id="CP103",
        category="secrets_handling",
        severity="MEDIUM",
        title="Non-cryptographic randomness for sensitive value",
        explanation="The random module is predictable and must not be used for tokens, keys or nonces.",
        recommendation="Use secrets.token_bytes/hex or os.urandom for security-sensitive randomness.",
        pattern=re.compile(
            r"(?i)(token|secret|password|passwd|api[_-]?key|nonce).*\brandom\.(?:random|randint|randrange|choice|choices)\s*\("
        ),
    ),
    Rule(
        rule_id="CP104",
        category="web_security",
        severity="MEDIUM",
        title="Template autoescaping disabled",
        explanation="Disabling HTML autoescaping can lead to cross-site scripting.",
        recommendation="Keep autoescape enabled and escape untrusted values.",
        pattern=re.compile(r"\bautoescape\s*=\s*False\b"),
    ),
    Rule(
        rule_id="CP105",
        category="path_traversal",
        severity="MEDIUM",
        title="File path built directly from request input",
        explanation="Using user-controlled input in filesystem paths can allow path traversal.",
        recommendation="Normalize paths, resolve against a fixed base directory and reject traversal.",
        pattern=re.compile(
            r"(?:\bopen\s*\(\s*(?:request\.|req\.|f[\"'])|os\.path\.join\s*\([^\n]*(?:request\.|req\.))"
        ),
    ),
    Rule(
        rule_id="CP201",
        category="debug",
        severity="LOW",
        title="Debug mode enabled",
        explanation="Running with debug=True can expose stack traces and internal details.",
        recommendation="Disable debug mode outside local development.",
        pattern=re.compile(r"\bdebug\s*=\s*True\b"),
    ),
]


def _snippet(line: str, redact: bool) -> str:
    text = line.strip()
    if len(text) > 160:
        text = text[:157] + "..."
    if redact:
        return "[REDACTED — credential-like value]"
    return text


def analyze_source_code(code: str, filename: str | None = None) -> dict[str, Any]:
    """Analyze source code text and return a risk classification.

    Returns a JSON-compatible dict with level (LOW/MEDIUM/HIGH), score,
    findings and a human-readable summary.
    """
    if not isinstance(code, str):
        raise TypeError("code must be a string")
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for line_no, line in enumerate(code.splitlines(), start=1):
        if not line.strip():
            continue
        for rule in RULES:
            if not rule.pattern.search(line):
                continue
            key = (rule.rule_id, line_no)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "rule_id": rule.rule_id,
                    "category": rule.category,
                    "severity": rule.severity,
                    "title": rule.title,
                    "line": line_no,
                    "explanation": rule.explanation,
                    "recommendation": rule.recommendation,
                    "snippet": _snippet(line, rule.redact),
                }
            )

    score = sum(SEVERITY_WEIGHTS[f["severity"]] for f in findings)
    severities = {f["severity"] for f in findings}
    if "HIGH" in severities or score >= 60:
        level = "HIGH"
    elif "MEDIUM" in severities or score >= 15:
        level = "MEDIUM"
    else:
        level = "LOW"

    if not findings:
        summary = "No security issues detected by the static rule set."
    else:
        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("HIGH", "MEDIUM", "LOW")}
        summary = (
            f"Detected {len(findings)} finding(s): "
            f"{counts['HIGH']} high, {counts['MEDIUM']} medium, {counts['LOW']} low. "
            f"Overall risk is {level}."
        )
    return {
        "level": level,
        "score": score,
        "findings": findings,
        "summary": summary,
        "analysis_type": "static_heuristic",
        "rules_checked": len(RULES),
        **({"filename": filename} if filename else {}),
    }
