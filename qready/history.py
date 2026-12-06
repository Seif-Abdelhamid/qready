"""Local finding history: every recorded scan, and each finding's lifecycle across scans (SQLite, standard library).

    qready scan ... --record qready-history.sqlite
    qready history qready-history.sqlite                 # timeline: counts per scan, what changed
    qready history qready-history.sqlite --changes       # only what changed in the latest scan (for alerts)
    qready history qready-history.sqlite --set ID --status scheduled --note "Q1 key rotation"

Identity: a finding's id is the hash of its line-independent fingerprint (:func:`qready.diff.fingerprint`: source,
asset, location without line numbers, message without numbers), so moving code within a file or a certificate
counting down to expiry does not create a "new" finding. Renaming a file does.

Lifecycle, derived per recorded scan: ``new`` (first seen), ``open`` (seen again), ``resolved`` (absent from a scan
of the same scope), ``reintroduced`` (present again after being resolved), ``accepted`` (an unexpired policy
exception). Manual states set with ``--set`` (``investigating``, ``scheduled``, ``migration-proposed``,
``migration-validated``) stay until the finding is resolved or the state is changed.

Scope: a finding only counts as resolved when the new scan covered the same sources (same scope label), so a code-only
scan does not "resolve" every TLS finding.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from .diff import identities

MANUAL = ("investigating", "scheduled", "migration-proposed", "migration-validated")
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY, at TEXT NOT NULL, scope TEXT NOT NULL, label TEXT NOT NULL, counts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sightings (
    scan_id INTEGER NOT NULL REFERENCES scans(id), fid TEXT NOT NULL, priority TEXT NOT NULL, source TEXT NOT NULL,
    location TEXT NOT NULL, asset TEXT NOT NULL, message TEXT NOT NULL, exception TEXT NOT NULL,
    PRIMARY KEY (scan_id, fid)
);
CREATE TABLE IF NOT EXISTS findings (
    fid TEXT PRIMARY KEY, scope TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    status TEXT NOT NULL, manual TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', priority TEXT NOT NULL,
    asset TEXT NOT NULL, location TEXT NOT NULL, times_resolved INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    scan_id INTEGER NOT NULL, fid TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
);
"""


def target_label(path: str | Path) -> str:
    """A scanned directory as ``name#hash``: stable across runs, without exposing the local absolute path."""
    full = str(Path(path).resolve())
    return f"{Path(full).name}#{hashlib.sha256(full.encode()).hexdigest()[:8]}"


def finding_ids(findings: list[dict]) -> list[str]:
    """Stable ids from the line-independent identities of :func:`qready.diff.identities`."""
    return [hashlib.sha256(k.encode()).hexdigest()[:16] for k in identities(findings)]


def connect(path: str | Path) -> sqlite3.Connection:
    """Open (and create) a history database."""
    db = sqlite3.connect(str(path))
    db.executescript(SCHEMA)
    return db


def record(
    db: sqlite3.Connection, findings: list[dict], scope: dict, at: datetime | None = None, targets: list[str] | None = None
) -> dict:
    """Record one scan; return the lifecycle events it produced.

    ``targets`` names what was scanned (``code:src``, ``tls:host:443``, ...); two scans have the same scope when
    their targets match, whatever they found. Without targets, the sources with results are used.
    """
    at = at or datetime.now(UTC)
    label = ",".join(sorted(targets)) if targets else ",".join(sorted(k for k, v in scope.items() if v))
    counts: dict[str, int] = {}
    for f in findings:
        if not f.get("exception"):
            counts[f["priority"]] = counts.get(f["priority"], 0) + 1
    cur = db.execute(
        "INSERT INTO scans (at, scope, label, counts) VALUES (?, ?, ?, ?)",
        (at.isoformat(timespec="seconds"), json.dumps(scope), label, json.dumps(counts)),
    )
    sid = cur.lastrowid
    events: dict[str, list[str]] = {"new": [], "reintroduced": [], "resolved": [], "worsened": [], "accepted": []}
    seen = set()
    for f, fid in zip(findings, finding_ids(findings), strict=True):
        if fid in seen:
            continue
        seen.add(fid)
        db.execute(
            "INSERT INTO sightings VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (sid, fid, f["priority"], f["source"], f["location"], f["asset"], f["message"], f.get("exception", "")),
        )
        row = db.execute("SELECT status, priority FROM findings WHERE fid = ?", (fid,)).fetchone()
        status = "accepted" if f.get("exception") else "open"
        if row is None:
            event = "accepted" if status == "accepted" else "new"
            db.execute(
                "INSERT INTO findings (fid, scope, first_seen, last_seen, status, priority, asset, location) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    fid,
                    label,
                    sid,
                    sid,
                    "accepted" if status == "accepted" else "new",
                    f["priority"],
                    f["asset"],
                    f["location"],
                ),
            )
            events[event].append(fid)
            continue
        old_status, old_prio = row
        if old_status == "resolved":
            events["reintroduced"].append(fid)
            status = "reintroduced"
        elif status == "accepted" and old_status != "accepted":
            events["accepted"].append(fid)
        if f["priority"] < old_prio:  # "P0" < "P1": more urgent than before
            events["worsened"].append(fid)
        db.execute(
            "UPDATE findings SET last_seen = ?, status = ?, priority = ?, location = ?, "
            "manual = CASE WHEN ? = 'reintroduced' THEN '' ELSE manual END WHERE fid = ?",
            (sid, status, f["priority"], f["location"], status, fid),
        )
    # resolved: was present in the previous scan of the same scope, absent now
    prev = db.execute("SELECT id FROM scans WHERE label = ? AND id < ? ORDER BY id DESC LIMIT 1", (label, sid)).fetchone()
    if prev:
        before = {r[0] for r in db.execute("SELECT fid FROM sightings WHERE scan_id = ?", (prev[0],))}
        for fid in sorted(before - seen):
            db.execute(
                "UPDATE findings SET status = 'resolved', manual = '', times_resolved = times_resolved + 1 WHERE fid = ?",
                (fid,),
            )
            events["resolved"].append(fid)
    for event, fids in events.items():
        for fid in fids:
            db.execute("INSERT INTO events VALUES (?, ?, ?, '')", (sid, fid, event))
    db.commit()
    return {"scan": sid, "label": label, **{k: len(v) for k, v in events.items()}, "ids": events}


def set_status(db: sqlite3.Connection, fid: str, status: str, note: str = "") -> None:
    """Record a manual lifecycle state (investigating, scheduled, ...) for an open finding."""
    if status not in MANUAL:
        raise ValueError(f"status must be one of {', '.join(MANUAL)}")
    row = db.execute("SELECT status FROM findings WHERE fid = ?", (fid,)).fetchone()
    if row is None:
        raise LookupError(f"no finding {fid}")
    if row[0] == "resolved":
        raise ValueError(f"{fid} is resolved; it can only change by being seen again")
    last = db.execute("SELECT MAX(id) FROM scans").fetchone()[0]
    db.execute("UPDATE findings SET manual = ?, note = ? WHERE fid = ?", (status, note, fid))
    db.execute("INSERT INTO events VALUES (?, ?, ?, ?)", (last, fid, f"set:{status}", note))
    db.commit()


def timeline(db: sqlite3.Connection) -> list[dict]:
    """One row per scan: time, scope, open counts by priority, and lifecycle events."""
    rows = []
    for sid, at, label, counts in db.execute("SELECT id, at, label, counts FROM scans ORDER BY id"):
        ev = dict(db.execute("SELECT event, COUNT(*) FROM events WHERE scan_id = ? GROUP BY event", (sid,)).fetchall())
        rows.append({"scan": sid, "at": at, "scope": label, "open": json.loads(counts), "events": ev})
    return rows


def changes(db: sqlite3.Connection, scan_id: int | None = None) -> list[dict]:
    """Findings that changed in one scan (default: the latest): new, reintroduced, worsened, resolved, accepted."""
    sid = scan_id or db.execute("SELECT MAX(id) FROM scans").fetchone()[0]
    out = []
    q = (
        "SELECT e.event, e.fid, f.priority, f.asset, f.location, f.status, f.manual, f.note "
        "FROM events e JOIN findings f ON f.fid = e.fid WHERE e.scan_id = ? AND e.event NOT LIKE 'set:%' ORDER BY f.priority"
    )
    for event, fid, prio, asset, loc, status, manual, note in db.execute(q, (sid,)):
        out.append({"event": event, "id": fid, "priority": prio, "asset": asset, "location": loc, "status": status,
                    "manual": manual, "note": note})  # fmt: skip
    return out


def inventory(db: sqlite3.Connection) -> list[dict]:
    """Every finding ever seen with its current lifecycle state."""
    cols = (
        "id",
        "status",
        "manual",
        "note",
        "priority",
        "asset",
        "location",
        "first_seen",
        "last_seen",
        "times_resolved",
    )
    q = "SELECT fid, status, manual, note, priority, asset, location, first_seen, last_seen, times_resolved FROM findings"
    return [dict(zip(cols, r, strict=True)) for r in db.execute(q + " ORDER BY status = 'resolved', priority, asset")]


def export(db: sqlite3.Connection) -> dict:
    """JSON for the dashboard: timeline and current inventory."""
    return {"format": "qready-history", "version": 1, "timeline": timeline(db), "findings": inventory(db)}
