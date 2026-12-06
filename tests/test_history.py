"""Finding lifecycle across recorded scans: new, open, resolved, reintroduced, accepted, manual states."""

import json
import sqlite3
from contextlib import closing

import pytest

from qready import cli, history
from qready.diff import diff_findings

CODE = {"source": "code", "asset": "MD5", "message": "MD5 in use (hashlib.md5(b))", "priority": "P0"}
CERT = {
    "source": "tls",
    "location": "shop:443",
    "asset": "cert CN=shop",
    "message": "expires in 29 days",
    "priority": "P2",
}
SCOPE_CODE = {"source call sites": 3, "TLS endpoints": 0}
SCOPE_ALL = {"source call sites": 3, "TLS endpoints": 1}


def f(base, **kw):
    """A finding dict."""
    return {**base, **kw}


def run(db, findings, scope=SCOPE_ALL):
    """Record and return the event counts."""
    return history.record(db, findings, scope)


@pytest.fixture
def db():
    """In-memory history."""
    with closing(history.connect(":memory:")) as conn:
        yield conn


def test_moving_code_keeps_identity_and_two_identical_calls_stay_two(db):
    """Line numbers do not define identity; duplicates are numbered in line order."""
    e1 = run(db, [f(CODE, location="app.py:10"), f(CODE, location="app.py:40")])
    assert e1["new"] == 2
    e2 = run(db, [f(CODE, location="app.py:13"), f(CODE, location="app.py:43")])  # three lines inserted above
    assert e2["new"] == 0 and e2["resolved"] == 0
    d = diff_findings([f(CODE, location="app.py:10")], [f(CODE, location="app.py:99")])
    assert not d.new and not d.resolved and len(d.unchanged) == 1


def test_resolved_then_reintroduced_and_countdown_is_not_new(db):
    """A certificate counting down stays one finding; a fix then a revert is reintroduced, and priority rises are
    worsened.
    """
    run(db, [f(CERT), f(CODE, location="a.py:1")])
    e2 = run(db, [f(CERT, message="expires in 5 days", priority="P0")])
    assert e2["resolved"] == 1 and e2["new"] == 0 and e2["worsened"] == 1
    e3 = run(db, [f(CERT, message="expires in 4 days", priority="P0"), f(CODE, location="a.py:7")])
    assert e3["reintroduced"] == 1
    inv = {r["asset"]: r for r in history.inventory(db)}
    assert inv["MD5"]["status"] == "reintroduced" and inv["MD5"]["times_resolved"] == 1


def test_a_narrower_scan_does_not_resolve_other_sources(db):
    """A code-only scan has a different scope, so the TLS finding is not marked resolved."""
    run(db, [f(CERT), f(CODE, location="a.py:1")], SCOPE_ALL)
    e = run(db, [f(CODE, location="a.py:1")], SCOPE_CODE)
    assert e["resolved"] == 0


def test_exceptions_are_accepted_and_manual_states(db):
    """Policy exceptions become accepted; manual states stick until resolution and are refused on resolved findings."""
    e = run(db, [f(CODE, location="a.py:1", exception="ticket SEC-1 until 2027-01-01")])
    assert e["accepted"] == 1
    run(db, [f(CERT)])
    fid = next(r["id"] for r in history.inventory(db) if r["asset"] == "cert CN=shop")
    history.set_status(db, fid, "scheduled", "rotate with the Q1 CA")
    assert next(r for r in history.inventory(db) if r["id"] == fid)["manual"] == "scheduled"
    md5 = next(r["id"] for r in history.inventory(db) if r["asset"] == "MD5")
    with pytest.raises(ValueError, match="resolved"):
        history.set_status(db, md5, "investigating")
    with pytest.raises(ValueError, match="status"):
        history.set_status(db, fid, "fixed")


def test_changes_lists_only_the_latest_scan(db):
    """--changes is the notification feed: unchanged findings are not repeated."""
    run(db, [f(CERT)])
    run(db, [f(CERT), f(CODE, location="b.py:2")])
    ch = history.changes(db)
    assert [(c["event"], c["asset"]) for c in ch] == [("new", "MD5")]


def test_cli_record_history_and_export(tmp_path, capsys):
    """Scan --record, then history (timeline, --changes, --set, --json)."""
    code = tmp_path / "src"
    code.mkdir()
    (code / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    dbf = tmp_path / "h.sqlite"
    for _ in range(2):
        cli.main(["scan", "--code", str(code), "--record", str(dbf), "--report", str(tmp_path / "r.md")])
    (code / "app.py").write_text("import hashlib\nhashlib.sha256(b'x')\n")
    cli.main(["scan", "--code", str(code), "--record", str(dbf), "--report", str(tmp_path / "r.md")])
    capsys.readouterr()
    assert cli.main(["history", str(dbf), "--json", str(tmp_path / "h.json")]) == 0
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 3 and "new 1" in out[0] and "no changes" in out[1] and "resolved 1" in out[2]
    doc = json.loads((tmp_path / "h.json").read_text())
    assert doc["format"] == "qready-history" and doc["findings"][0]["status"] == "resolved"
    assert cli.main(["history", str(dbf), "--changes"]) == 0
    assert "resolved" in capsys.readouterr().out
    with closing(sqlite3.connect(dbf)) as raw:  # the source text of findings is stored, never file contents
        assert raw.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 2


def test_target_label_hides_absolute_paths(tmp_path):
    """Scopes stay comparable between runs but never store the local absolute path."""
    a = history.target_label(tmp_path)
    assert a == history.target_label(str(tmp_path)) and str(tmp_path.parent) not in a and a.startswith(tmp_path.name + "#")
