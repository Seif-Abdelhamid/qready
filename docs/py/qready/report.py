"""Markdown migration report."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

from .findings import Finding

TITLES = {
    "P0": "P0: fix now (broken or failing today)",
    "P1": "P1: key exchange (harvest-now-decrypt-later exposure)",
    "P2": "P2: signatures and long-lived keys",
    "P3": "P3: quantum-safe or tracked",
}


def _esc(text: str) -> str:
    return text.replace("|", "\\|")


def render(findings: list[Finding], scope: dict[str, int], now: datetime | None = None) -> str:
    """Render prioritized findings as Markdown."""
    now = now or datetime.now(UTC)
    counts = Counter(f.priority for f in findings if not f.exception)
    lines = [
        "# qready crypto inventory",
        "",
        f"Generated {now:%Y-%m-%d %H:%M} UTC. Scope: "
        + ", ".join(f"{v} {k}" for k, v in scope.items() if v)
        + ". Transition dates from NIST IR 8547 (final, Oct 2026); categories from FIPS 203/204/205.",
        "",
        "Confidence: _confirmed_ = observed directly or resolved through an import; _pattern_ = name match without"
        " import resolution; _inferred_ = algorithm deduced from context.",
        "",
        "| Priority | Findings |",
        "|---|---|",
        *[f"| {TITLES[p]} | {counts.get(p, 0)} |" for p in TITLES],
        "",
    ]
    accepted = [f for f in findings if f.exception]
    findings = [f for f in findings if not f.exception]
    for p, title in TITLES.items():
        items = [f for f in findings if f.priority == p]
        if not items:
            continue
        lines += [
            f"## {title}",
            "",
            "| Source | Location | Asset | Finding | Confidence | NIST transition |",
            "|---|---|---|---|---|---|",
        ]
        lines += [
            f"| {f.source} | `{_esc(f.location)}` | {_esc(f.asset)} | {_esc(f.message)} | {f.confidence} | {_esc(f.transition)} |"
            for f in items
        ]
        lines.append("")
    if accepted:
        lines += [
            "## Accepted exceptions (policy)",
            "",
            "| Priority | Source | Location | Asset | Finding | Exception |",
            "|---|---|---|---|---|---|",
        ]
        lines += [
            f"| {f.priority} | {f.source} | `{_esc(f.location)}` | {_esc(f.asset)} | {_esc(f.message)} | {_esc(f.exception)} |"
            for f in accepted
        ]
        lines.append("")
    return "\n".join(lines)
