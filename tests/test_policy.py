"""Policy-as-code: disallowed algorithms, minimum RSA size, and expiring exceptions (qready.policy)."""

import json
from datetime import date

import pytest

from qready import cli
from qready.findings import Finding
from qready.policy import PolicyError, apply_policy, load_policy

TODAY = date(2026, 12, 6)


def write(tmp_path, text):
    p = tmp_path / "qready.toml"
    p.write_text(text)
    return p


def f(priority, asset, location, source="code"):
    return Finding(priority, source, location, asset, f"{asset} in use")


def test_exception_needs_reason_owner_and_expiry(tmp_path):
    with pytest.raises(PolicyError, match="expires"):
        load_policy(write(tmp_path, '[[exception]]\nasset = "SHA-1"\nlocation = "*"\nreason = "x"\nowner = "a"\n'))
    with pytest.raises(PolicyError, match="owner"):
        load_policy(write(tmp_path, '[[exception]]\nasset = "SHA-1"\nlocation = "*"\nreason = "x"\nexpires = 2027-01-01\n'))
    with pytest.raises(PolicyError, match="unknown key"):
        load_policy(write(tmp_path, "[policy]\nmin_rsa = 2048\n"))


def test_exception_matches_asset_and_path_glob_and_is_kept_visible(tmp_path):
    pol = load_policy(
        write(
            tmp_path,
            '[[exception]]\nasset = "SHA-1"\nlocation = "legacy/*"\nreason = "git object ids"\n'
            'owner = "platform"\nexpires = 2027-06-30\n',
        )
    )
    out = apply_policy([f("P0", "SHA-1", "legacy/hash.py:3"), f("P0", "SHA-1", "app/hash.py:9")], pol, TODAY)
    excepted = [x for x in out if x.exception]
    assert len(excepted) == 1 and excepted[0].location == "legacy/hash.py:3"
    assert "platform" in excepted[0].exception and "2027-06-30" in excepted[0].exception


def test_expired_exception_stops_applying_and_is_reported(tmp_path):
    pol = load_policy(
        write(
            tmp_path,
            '[[exception]]\nasset = "MD5"\nlocation = "*"\nreason = "temp"\nowner = "sec"\nexpires = 2026-11-30\n',
        )
    )
    out = apply_policy([f("P0", "MD5", "a.py:1")], pol, TODAY)
    assert not any(x.exception for x in out)
    expired = [x for x in out if x.source == "policy"]
    assert expired and expired[0].priority == "P0" and "expired on 2026-11-30" in expired[0].message


def test_disallowed_algorithms_and_minimum_rsa_escalate_to_p0(tmp_path):
    pol = load_policy(write(tmp_path, '[policy]\nname = "acme"\ndisallowed = ["3DES", "Ed25519"]\nmin_rsa_bits = 3072\n'))
    out = apply_policy(
        [
            f("P2", "Ed25519", "a.go:1"),
            f("P2", "RSA-2048", "b.py:2"),
            f("P2", "RSA-4096", "c.py:3"),
            f("P2", "RSA", "d.py:4"),
        ],
        pol,
        TODAY,
    )
    by_loc = {x.location: x for x in out}
    assert by_loc["a.go:1"].priority == "P0" and "disallowed by policy acme" in by_loc["a.go:1"].message
    assert by_loc["b.py:2"].priority == "P0" and "below the 3072-bit minimum" in by_loc["b.py:2"].message
    assert by_loc["c.py:3"].priority == "P2" and by_loc["d.py:4"].priority == "P2"  # unknown size is not guessed


def test_cli_policy_gate_ignores_excepted_findings_and_writes_json(tmp_path):
    code = tmp_path / "src"
    code.mkdir()
    (code / "legacy.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    pol = write(
        tmp_path,
        '[[exception]]\nasset = "MD5"\nlocation = "legacy.py:*"\nreason = "cache key"\nowner = "web"\nexpires = 2099-01-01\n',
    )
    out = tmp_path / "f.json"
    rc = cli.main(
        [
            "scan",
            "--code",
            str(code),
            "--policy",
            str(pol),
            "--fail-on",
            "P0",
            "--json",
            str(out),
            "--report",
            str(tmp_path / "r.md"),
        ]
    )
    assert rc == 0
    data = json.loads(out.read_text())
    assert data["findings"][0]["exception"] and data["findings"][0]["asset"] == "MD5"
    assert "Accepted exceptions" in (tmp_path / "r.md").read_text()
    rc = cli.main(["scan", "--code", str(code), "--fail-on", "P0", "--report", str(tmp_path / "r2.md")])
    assert rc == 1  # without the policy, the same MD5 trips the gate


def test_cli_rejects_bad_policy(tmp_path, capsys):
    bad = write(tmp_path, "[[exception]]\nasset = 1\n")
    assert cli.main(["scan", "--code", str(tmp_path), "--policy", str(bad)]) == 2
    assert "policy" in capsys.readouterr().err
