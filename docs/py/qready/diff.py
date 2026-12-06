"""Finding lifecycle between two scans, and a regression gate for pull requests.

``qready diff old.json new.json`` compares two ``qready scan --json`` outputs:

- **new**: in the new scan only (introduced, or reintroduced after a fix);
- **resolved**: in the old scan only (remediated, or the asset is gone);
- **changed**: same finding, different priority (e.g. a certificate moving into its expiry window);
- **unchanged**: everything else.

A finding's identity is its source, location, asset and message with numbers removed, so "expires in 29 days"
and "expires in 3 days" are the same finding and only the priority change is reported. ``--fail-on-new P1``
fails only when the change *introduces* a finding at or above P1: known debt does not block every PR.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


def fingerprint(f: dict) -> str:
    """Stable identity of a finding across scans (priority and day counts excluded)."""
    message = re.sub(r"\d+", "#", str(f.get("message", "")))
    return "|".join([str(f.get("source", "")), str(f.get("location", "")), str(f.get("asset", "")), message])


@dataclass
class Diff:
    """Lifecycle buckets."""

    new: list[dict] = field(default_factory=list)
    resolved: list[dict] = field(default_factory=list)
    changed: list[dict] = field(default_factory=list)  # {"old": finding, "new": finding}
    unchanged: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        """JSON-ready buckets."""
        return {"new": self.new, "resolved": self.resolved, "changed": self.changed, "unchanged": self.unchanged}


def diff_findings(old: list[dict], new: list[dict]) -> Diff:
    """Classify every finding of two scans into new / resolved / changed / unchanged."""
    before = {fingerprint(f): f for f in old}
    after = {fingerprint(f): f for f in new}
    d = Diff()
    for key, f in after.items():
        if key not in before:
            d.new.append(f)
        elif before[key].get("priority") != f.get("priority"):
            d.changed.append({"old": before[key], "new": f})
        else:
            d.unchanged.append(f)
    d.resolved = [f for key, f in before.items() if key not in after]
    for bucket in (d.new, d.resolved, d.unchanged):
        bucket.sort(key=lambda f: (ORDER.get(f.get("priority", "P3"), 3), str(f.get("location", ""))))
    return d


def regressions(d: Diff, threshold: str) -> list[dict]:
    """New findings, and findings whose priority rose, at or above ``threshold`` (excepted ones excluded)."""
    limit = ORDER[threshold]
    rose = [c["new"] for c in d.changed if ORDER.get(c["new"]["priority"], 3) < ORDER.get(c["old"]["priority"], 3)]
    return [f for f in d.new + rose if ORDER.get(f.get("priority", "P3"), 3) <= limit and not f.get("exception")]


def render(d: Diff) -> str:
    """Markdown summary of a diff."""

    def rows(items: list[dict]) -> list[str]:
        return [
            f"| {f.get('priority')} | {f.get('source')} | `{f.get('location')}` | {f.get('asset')} | {f.get('message')} |"
            for f in items
        ]

    head = "| Priority | Source | Location | Asset | Finding |\n|---|---|---|---|---|"
    out = ["# qready diff", ""]
    for title, items in (("New", d.new), ("Resolved", d.resolved)):
        out += [f"## {title} ({len(items)})", ""]
        if items:
            out += [head, *rows(items)]
        out.append("")
    out += [f"## Priority changed ({len(d.changed)})", ""]
    out += [
        f"- `{c['new'].get('location')}` {c['new'].get('asset')}: {c['old'].get('priority')} -> {c['new'].get('priority')}"
        for c in d.changed
    ]
    out += ["", f"Unchanged: {len(d.unchanged)}", ""]
    return "\n".join(out)
