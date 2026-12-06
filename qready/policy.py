"""Organization policy as code (``qready.toml``): deterministic, reviewable adjustments to the findings.

    [policy]
    name = "acme"
    disallowed = ["3DES", "SHA-1"]   # always P0 for this organization (matched against the finding's asset)
    min_rsa_bits = 3072              # RSA keys with a known smaller size become P0

    [[exception]]                    # an accepted risk; every field is required
    asset = "SHA-1"                  # glob on the algorithm/asset name
    location = "legacy/*"            # glob on file:line, host:port or token/label
    reason = "git object ids, not a security use"
    owner = "platform-team"
    expires = 2027-06-30             # TOML date; an exception without one is rejected

An excepted finding keeps its priority and stays in the report, marked with the exception, but no longer trips
``--fail-on``. An expired exception stops applying and adds its own P0 finding, so accepted risk cannot
silently become permanent. Nothing here guesses: an RSA key of unknown size is never treated as too small.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field, replace
from datetime import date
from fnmatch import fnmatchcase
from pathlib import Path

from .findings import Finding


class PolicyError(ValueError):
    """The policy file is malformed."""


@dataclass(frozen=True)
class Exception_:
    """One accepted risk."""

    asset: str
    location: str
    reason: str
    owner: str
    expires: date


@dataclass(frozen=True)
class Policy:
    """A loaded policy."""

    name: str = "policy"
    disallowed: tuple[str, ...] = ()
    min_rsa_bits: int | None = None
    exceptions: tuple[Exception_, ...] = field(default_factory=tuple)


_POLICY_KEYS = {"name", "disallowed", "min_rsa_bits"}
_EXC_KEYS = {"asset", "location", "reason", "owner", "expires"}


def load_policy(path: str | Path) -> Policy:
    """Parse and validate a qready.toml policy file."""
    try:
        data = tomllib.loads(Path(path).read_text())
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    unknown = set(data) - {"policy", "exception"}
    if unknown:
        raise PolicyError(f"unknown key(s) {sorted(unknown)} in policy")
    p = data.get("policy", {})
    bad = set(p) - _POLICY_KEYS
    if bad:
        raise PolicyError(f"unknown key(s) {sorted(bad)} in [policy]")
    disallowed = p.get("disallowed", [])
    if not isinstance(disallowed, list) or not all(isinstance(x, str) for x in disallowed):
        raise PolicyError("[policy] disallowed must be a list of algorithm names")
    min_rsa = p.get("min_rsa_bits")
    if min_rsa is not None and (not isinstance(min_rsa, int) or isinstance(min_rsa, bool) or min_rsa < 1024):
        raise PolicyError("[policy] min_rsa_bits must be an integer >= 1024")
    exceptions = []
    for i, e in enumerate(data.get("exception", []), 1):
        if not isinstance(e, dict):
            raise PolicyError(f"exception #{i} must be a table")
        missing = _EXC_KEYS - set(e)
        if missing:
            raise PolicyError(f"exception #{i} is missing {sorted(missing)} (asset, location, reason, owner, expires)")
        if set(e) - _EXC_KEYS:
            raise PolicyError(f"exception #{i} has unknown key(s) {sorted(set(e) - _EXC_KEYS)}")
        if not isinstance(e["expires"], date):
            raise PolicyError(f"exception #{i}: expires must be a TOML date like 2027-06-30")
        for k in ("asset", "location", "reason", "owner"):
            if not isinstance(e[k], str) or not e[k].strip():
                raise PolicyError(f"exception #{i}: {k} must be a non-empty string")
        exceptions.append(Exception_(e["asset"], e["location"], e["reason"], e["owner"], e["expires"]))
    return Policy(str(p.get("name", "policy")), tuple(disallowed), min_rsa, tuple(exceptions))


def _rsa_bits(asset: str) -> int | None:
    m = re.fullmatch(r"RSA-(\d+)", asset)
    return int(m.group(1)) if m else None


def apply_policy(findings: list[Finding], policy: Policy, today: date | None = None) -> list[Finding]:
    """Escalate disallowed algorithms and small RSA keys, then attach unexpired exceptions."""
    today = today or date.today()
    out: list[Finding] = []
    for f in findings:
        asset = f.asset.removeprefix("cert ").strip()
        names = {f.asset, asset}
        if any(fnmatchcase(n, d) for n in names for d in policy.disallowed):
            f = replace(f, priority="P0", message=f"{f.message} (disallowed by policy {policy.name})")
        bits = _rsa_bits(asset)
        if policy.min_rsa_bits and bits is not None and bits < policy.min_rsa_bits:
            f = replace(
                f,
                priority="P0",
                message=f"{f.message} (below the {policy.min_rsa_bits}-bit minimum of policy {policy.name})",
            )
        out.append(f)
    live = [e for e in policy.exceptions if e.expires >= today]
    for e in policy.exceptions:
        if e.expires < today:
            out.append(
                Finding(
                    "P0",
                    "policy",
                    e.location,
                    e.asset,
                    f"exception expired on {e.expires.isoformat()} (owner {e.owner}: {e.reason}); review or remove it",
                )
            )
    result = []
    for f in out:
        if f.source != "policy":
            for e in live:
                if fnmatchcase(f.asset, e.asset) and fnmatchcase(f.location, e.location):
                    f = replace(f, exception=f"accepted until {e.expires.isoformat()} by {e.owner}: {e.reason}")
                    break
        result.append(f)
    return result
