"""Migration recipes: reviewable, deterministic changes that move a system toward post-quantum cryptography.

Recipe ``tls-groups`` (nginx): offer the hybrid ML-KEM key exchange first.

- ``ssl_ecdh_curve`` lists that lack an ML-KEM group get ``X25519MLKEM768`` prepended. The classical groups stay,
  so clients without ML-KEM keep connecting (hybrid needs both sides; negotiation falls back to X25519).
- ``ssl_protocols`` lists without ``TLSv1.3`` get it added: the hybrid groups exist only in TLS 1.3.
- ``ssl_ecdh_curve auto`` or no directive at all means "OpenSSL defaults", which already put X25519MLKEM768 first
  in OpenSSL >= 3.5. That is reported, not rewritten.
- ``include`` files are reported, not followed: run the recipe on each file.

Nothing is guessed and nothing else is touched: every change is one directive on one line, shown as a unified
diff with the rationale, prerequisites, validation steps and rollback. Files are written only on request, with a
``.bak`` copy. Sources: draft-ietf-tls-ecdhe-mlkem (X25519MLKEM768, codepoint 0x11ec), FIPS 203, NIST IR 8547
(key establishment first, against harvest-now-decrypt-later).
"""

from __future__ import annotations

import difflib
import re
from dataclasses import asdict, dataclass, field

HYBRID_GROUP = "X25519MLKEM768"
_DIRECTIVE = re.compile(r"(?P<indent>\s*)(?P<name>ssl_ecdh_curve|ssl_protocols)\s+(?P<value>[^;#]+?)\s*;")
_INCLUDE = re.compile(r"^\s*include\s+([^;]+);")

PREREQUISITES = [
    "nginx built against OpenSSL >= 3.5 (check `nginx -V`; older OpenSSL rejects X25519MLKEM768 at startup)",
    "TLS 1.3 enabled end to end (load balancers or proxies in front must not terminate with TLS 1.2 only)",
]
VALIDATION = [
    "nginx -t (configuration test) before reload",
    "qready scan --tls HOST:443 before and after: the finding 'no ML-KEM hybrid key exchange' must disappear",
    "openssl s_client -connect HOST:443 -groups X25519 must still succeed (classical clients keep working)",
]
ROLLBACK = "restore the .bak file written by --write (or apply the diff in reverse), then nginx -t && nginx -s reload"


@dataclass(frozen=True)
class Change:
    """One edited directive."""

    kind: str  # prepend-hybrid-group | enable-tls13
    line: int
    before: str
    after: str
    why: str


@dataclass
class Plan:
    """The proposed migration for one file."""

    path: str
    new_text: str
    changes: list[Change] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    diff: str = ""
    recipe: str = "tls-groups/nginx"
    prerequisites: list[str] = field(default_factory=lambda: list(PREREQUISITES))
    validation: list[str] = field(default_factory=lambda: list(VALIDATION))
    rollback: str = ROLLBACK

    @property
    def changed(self) -> bool:
        """True when the recipe proposes at least one edit."""
        return bool(self.changes)

    def to_dict(self) -> dict:
        """Machine-readable plan (evidence for review)."""
        return {
            "recipe": self.recipe,
            "path": self.path,
            "changed": self.changed,
            "changes": [asdict(c) for c in self.changes],
            "notes": self.notes,
            "prerequisites": self.prerequisites,
            "validation": self.validation,
            "rollback": self.rollback,
            "diff": self.diff,
        }


def _edit_curve(value: str) -> str | None:
    groups = [g for g in value.split(":") if g]
    if any("mlkem" in g.lower() for g in groups):
        return None
    if [g.lower() for g in groups] == ["auto"]:
        return None
    return ":".join([HYBRID_GROUP, *groups])


def _edit_protocols(value: str) -> str | None:
    protos = value.split()
    if "TLSv1.3" in protos:
        return None
    return " ".join([*protos, "TLSv1.3"])


def plan_nginx(text: str, path: str = "nginx.conf") -> Plan:
    """Propose the tls-groups migration for one nginx configuration file's text."""
    lines = text.splitlines(keepends=True)
    plan = Plan(path=path, new_text=text)
    saw_curve = False
    for i, line in enumerate(lines):
        code = line.split("#", 1)[0]
        inc = _INCLUDE.match(code)
        if inc:
            plan.notes.append(f"line {i + 1}: include {inc.group(1).strip()} is not followed; run the recipe on that file too")
        original = line.rstrip("\n")
        for m in reversed(list(_DIRECTIVE.finditer(code))):  # right to left: earlier offsets stay valid
            name, value = m.group("name"), m.group("value").strip()
            if name == "ssl_ecdh_curve":
                saw_curve = True
                new = _edit_curve(value)
                if new is None:
                    if value.lower() == "auto":
                        plan.notes.append(
                            f"line {i + 1}: ssl_ecdh_curve auto uses OpenSSL's defaults (hybrid first in OpenSSL >= 3.5)"
                        )
                    continue
                kind, why = "prepend-hybrid-group", "offer hybrid ML-KEM first; keep classical groups for older clients"
            else:
                new = _edit_protocols(value)
                if new is None:
                    continue
                kind, why = "enable-tls13", "X25519MLKEM768 exists only in TLS 1.3"
            line = line[: m.start("value")] + new + line[m.end("value") :]
            lines[i] = line
            plan.changes.append(Change(kind, i + 1, original, line.rstrip("\n"), why))
    if not saw_curve:
        plan.notes.append(
            "no ssl_ecdh_curve: nginx uses OpenSSL's default groups, which offer X25519MLKEM768 first only with "
            "OpenSSL >= 3.5 (verify with nginx -V and qready scan --tls)"
        )
    plan.changes.sort(key=lambda c: (c.line, c.kind))
    plan.new_text = "".join(lines)
    if plan.changed:
        plan.diff = "".join(
            difflib.unified_diff(text.splitlines(keepends=True), lines, fromfile=path, tofile=f"{path} (proposed)")
        )
    return plan


def render(plan: Plan) -> str:
    """Human-readable plan: diff, why, prerequisites, validation and rollback."""
    out = [f"# qready migrate {plan.recipe}: {plan.path}", ""]
    if plan.changed:
        out += [plan.diff.rstrip("\n"), "", "Changes:"]
        out += [f"- line {c.line} ({c.kind}): {c.why}" for c in plan.changes]
    else:
        out.append("No change proposed.")
    if plan.notes:
        out += ["", "Notes:"] + [f"- {n}" for n in plan.notes]
    out += ["", "Prerequisites:"] + [f"- {p}" for p in plan.prerequisites]
    out += ["", "Validate:"] + [f"- {v}" for v in plan.validation]
    out += ["", f"Rollback: {plan.rollback}", ""]
    return "\n".join(out)


# ----------------------------------------------------------------------------------------------- HAProxy
HAPROXY_PREREQUISITES = [
    "HAProxy linked against OpenSSL >= 3.5 (`haproxy -vv` shows the OpenSSL version; older ones reject the group name)",
    "TLS 1.3 allowed on the bind lines (hybrid groups exist only in TLS 1.3)",
]
HAPROXY_VALIDATION = [
    "haproxy -c -f haproxy.cfg (configuration check) before reload",
    "qready scan --tls HOST:443 before and after: 'no ML-KEM hybrid key exchange' must disappear",
    "openssl s_client -connect HOST:443 -groups X25519 must still succeed (classical clients keep working)",
]
HAPROXY_ROLLBACK = "restore the .bak file written by --write (or apply the diff in reverse), then haproxy -c and reload"
_HAP_CURVES = re.compile(r"(?P<key>\b(?:ssl-default-bind-curves|curves))\s+(?P<value>\S+)")
_HAP_MAXVER = re.compile(r"(?P<key>\bssl-max-ver)\s+(?P<value>TLSv1\.[012]|SSLv3)\b")


def plan_haproxy(text: str, path: str = "haproxy.cfg") -> Plan:
    """Propose the tls-groups migration for one HAProxy configuration.

    ``ssl-default-bind-curves`` and per-bind ``curves`` lists without an ML-KEM group get X25519MLKEM768 prepended
    (classical groups kept). ``ssl-max-ver`` below TLS 1.3 is raised to TLSv1.3 and ``no-tlsv13`` is removed, because
    the hybrid group needs TLS 1.3. ``force-tlsv12`` is reported, not rewritten (it pins the protocol on purpose).
    Without any curve list HAProxy uses OpenSSL's defaults, which offer X25519MLKEM768 first with OpenSSL >= 3.5.
    """
    lines = text.splitlines(keepends=True)
    plan = Plan(path=path, new_text=text, recipe="tls-groups/haproxy", prerequisites=list(HAPROXY_PREREQUISITES),
                validation=list(HAPROXY_VALIDATION), rollback=HAPROXY_ROLLBACK)  # fmt: skip
    saw_curves = False
    for i, line in enumerate(lines):
        code = line.split("#", 1)[0]
        original = line.rstrip("\n")
        edits = []  # (start, end, replacement, kind, why)
        for m in _HAP_CURVES.finditer(code):
            saw_curves = True
            new = _edit_curve(m.group("value"))
            if new:
                edits.append((m.start("value"), m.end("value"), new, "prepend-hybrid-group",
                              "offer hybrid ML-KEM first; keep classical groups for older clients"))  # fmt: skip
        for m in _HAP_MAXVER.finditer(code):
            edits.append((m.start("value"), m.end("value"), "TLSv1.3", "enable-tls13", "X25519MLKEM768 exists only in TLS 1.3"))
        for m in re.finditer(r"\s+no-tlsv13\b", code):
            edits.append((m.start(), m.end(), "", "enable-tls13", "no-tlsv13 disables the only protocol with hybrid groups"))
        if re.search(r"\bforce-tlsv1[0-2]\b", code):
            plan.notes.append(f"line {i + 1}: force-tlsv1x pins an old protocol; hybrid ML-KEM needs TLS 1.3 (not rewritten)")
        for start, end, new, kind, why in sorted(edits, reverse=True):  # right to left: offsets stay valid
            line = line[:start] + new + line[end:]
            plan.changes.append(Change(kind, i + 1, original, "", why))
        if edits:
            lines[i] = line
            plan.changes[-len(edits) :] = [
                Change(c.kind, c.line, c.before, line.rstrip("\n"), c.why) for c in plan.changes[-len(edits) :]
            ]
    if not saw_curves:
        plan.notes.append(
            "no curves / ssl-default-bind-curves: HAProxy uses OpenSSL's default groups, which offer X25519MLKEM768 "
            "first only with OpenSSL >= 3.5 (verify with haproxy -vv and qready scan --tls)"
        )
    plan.changes.sort(key=lambda c: (c.line, c.kind))
    plan.new_text = "".join(lines)
    if plan.changed:
        plan.diff = "".join(
            difflib.unified_diff(text.splitlines(keepends=True), lines, fromfile=path, tofile=f"{path} (proposed)")
        )
    return plan
