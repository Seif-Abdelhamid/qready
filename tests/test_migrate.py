"""qready.migrate: the nginx hybrid key-exchange recipe (pure text transforms; the lab validates behaviour)."""

import json

from qready import cli
from qready.migrate import HYBRID_GROUP, plan_nginx

CLASSICAL = """\
http {
    server {
        listen 443 ssl;
        server_name shop.example;
        ssl_certificate     /etc/ssl/shop.pem;   # leaf + chain
        ssl_certificate_key /etc/ssl/shop.key;
        ssl_protocols TLSv1.2;
        ssl_ecdh_curve X25519:prime256v1;
    }
}
"""


def test_prepends_hybrid_group_and_enables_tls13_keeping_everything_else():
    plan = plan_nginx(CLASSICAL)
    assert plan.changed
    new = plan.new_text
    assert "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;" in new
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in new
    assert "ssl_certificate     /etc/ssl/shop.pem;   # leaf + chain" in new  # untouched, comment kept
    assert len(new.splitlines()) == len(CLASSICAL.splitlines())
    kinds = [c.kind for c in plan.changes]
    assert kinds == ["enable-tls13", "prepend-hybrid-group"]
    assert all(c.line > 0 and c.before != c.after for c in plan.changes)
    assert plan.diff.startswith("--- nginx.conf") and "+        ssl_ecdh_curve X25519MLKEM768:" in plan.diff


def test_already_hybrid_is_left_alone():
    text = CLASSICAL.replace("TLSv1.2;", "TLSv1.2 TLSv1.3;").replace("X25519:prime256v1", f"{HYBRID_GROUP}:X25519")
    plan = plan_nginx(text)
    assert not plan.changed and plan.diff == ""


def test_default_groups_are_reported_not_rewritten():
    text = CLASSICAL.replace("        ssl_ecdh_curve X25519:prime256v1;\n", "")
    plan = plan_nginx(text)
    notes = " ".join(plan.notes)
    assert "no ssl_ecdh_curve" in notes and "OpenSSL >= 3.5" in notes
    assert [c.kind for c in plan.changes] == ["enable-tls13"]


def test_auto_and_multiple_servers_and_includes():
    text = (
        "server { listen 443 ssl; ssl_ecdh_curve auto; }\n"
        "server {\n  listen 8443 ssl;\n  ssl_ecdh_curve secp384r1;\n}\n"
        "include /etc/nginx/conf.d/*.conf;\n"
    )
    plan = plan_nginx(text)
    assert [c.kind for c in plan.changes] == ["prepend-hybrid-group"]  # 'auto' means OpenSSL defaults: not rewritten
    assert "ssl_ecdh_curve X25519MLKEM768:secp384r1;" in plan.new_text
    assert any("include" in n for n in plan.notes)


def test_cli_prints_diff_and_writes_only_with_write(tmp_path, capsys):
    conf = tmp_path / "nginx.conf"
    conf.write_text(CLASSICAL)
    assert cli.main(["migrate", "tls-groups", "--nginx", str(conf), "--plan", str(tmp_path / "plan.json")]) == 0
    out = capsys.readouterr().out
    assert "+        ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;" in out and "Rollback" in out
    assert conf.read_text() == CLASSICAL  # dry run by default
    plan = json.loads((tmp_path / "plan.json").read_text())
    assert plan["changed"] and plan["prerequisites"] and plan["validation"]
    assert cli.main(["migrate", "tls-groups", "--nginx", str(conf), "--write"]) == 0
    assert "X25519MLKEM768" in conf.read_text()
    assert (tmp_path / "nginx.conf.bak").read_text() == CLASSICAL
