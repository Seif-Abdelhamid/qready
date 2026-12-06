"""qready.diff: finding lifecycle between two scans (new / resolved / priority changed) and the PR regression gate."""

import json

from qready import cli
from qready.diff import diff_findings, fingerprint


def f(priority, location, asset, message, source="code"):
    return {"priority": priority, "source": source, "location": location, "asset": asset, "message": message}


def test_fingerprint_ignores_day_counts_and_priority():
    a = f("P0", "a.pem", "cert CN=x", "expires in 29 days (2027-01-04); renew", "file")
    b = f("P1", "a.pem", "cert CN=x", "expires in 3 days (2027-01-04); renew", "file")
    assert fingerprint(a) == fingerprint(b)


def test_lifecycle_classification():
    old = [
        f("P0", "a.py:1", "MD5", "MD5 in use (hashlib.md5)"),
        f("P2", "b.go:9", "RSA", "quantum-vulnerable signature"),
    ]
    new = [f("P1", "b.go:9", "RSA", "quantum-vulnerable signature"), f("P0", "c.js:4", "SHA-1", "SHA-1 in use")]
    d = diff_findings(old, new)
    assert [x["location"] for x in d.new] == ["c.js:4"]
    assert [x["location"] for x in d.resolved] == ["a.py:1"]
    assert [(x["old"]["priority"], x["new"]["priority"]) for x in d.changed] == [("P2", "P1")]
    assert d.unchanged == []


def _write(tmp_path, name, findings):
    p = tmp_path / name
    p.write_text(json.dumps({"scope": {}, "findings": findings}))
    return p


def test_cli_gate_trips_only_on_new_findings_at_or_above(tmp_path, capsys):
    base = _write(tmp_path, "base.json", [f("P0", "legacy.py:1", "MD5", "MD5 in use")])
    same = _write(tmp_path, "same.json", [f("P0", "legacy.py:1", "MD5", "MD5 in use")])
    worse = _write(
        tmp_path,
        "worse.json",
        [f("P0", "legacy.py:1", "MD5", "MD5 in use"), f("P1", "tls", "key exchange", "no ML-KEM")],
    )
    tracked = _write(
        tmp_path, "tracked.json", [f("P0", "legacy.py:1", "MD5", "MD5 in use"), f("P3", "x.go:1", "ML-KEM-768", "pq")]
    )
    assert cli.main(["diff", str(base), str(same), "--fail-on-new", "P1"]) == 0  # old debt does not block
    assert cli.main(["diff", str(base), str(worse), "--fail-on-new", "P1"]) == 1
    assert cli.main(["diff", str(base), str(tracked), "--fail-on-new", "P1"]) == 0  # new P3 is not a regression
    out = capsys.readouterr().out
    assert "New (1)" in out and "Resolved (0)" in out


def test_cli_diff_json_and_bad_input(tmp_path, capsys):
    a = _write(tmp_path, "a.json", [f("P2", "k", "RSA", "m")])
    b = _write(tmp_path, "b.json", [])
    out = tmp_path / "d.json"
    assert cli.main(["diff", str(a), str(b), "--json", str(out)]) == 0
    assert json.loads(out.read_text())["resolved"][0]["asset"] == "RSA"
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert cli.main(["diff", str(bad), str(b)]) == 2
    assert "diff" in capsys.readouterr().err
