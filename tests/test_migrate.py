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


HAPROXY = """\
global
    ssl-default-bind-curves X25519:P-256
    ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2
frontend https
    bind :443 ssl crt /etc/haproxy/site.pem curves P-384 no-tlsv13
    bind :8443 ssl crt /etc/haproxy/site.pem force-tlsv12
"""


def test_haproxy_recipe_prepends_hybrid_and_enables_tls13():
    """Curve lists gain X25519MLKEM768 first, TLS 1.3 is allowed, force-tlsv12 is only reported."""
    from qready.migrate import plan_haproxy

    plan = plan_haproxy(HAPROXY)
    new = plan.new_text.splitlines()
    assert new[1].strip() == "ssl-default-bind-curves X25519MLKEM768:X25519:P-256"
    assert "ssl-max-ver TLSv1.3" in new[2] and "ssl-min-ver TLSv1.2" in new[2]
    assert new[4].strip() == "bind :443 ssl crt /etc/haproxy/site.pem curves X25519MLKEM768:P-384"
    assert new[5] == HAPROXY.splitlines()[5]  # force-tlsv12 left alone
    assert any("force-tlsv1x" in n for n in plan.notes)
    assert {c.kind for c in plan.changes} == {"prepend-hybrid-group", "enable-tls13"}
    assert plan.to_dict()["recipe"] == "tls-groups/haproxy" and "haproxy -c" in plan.to_dict()["validation"][0]
    assert plan_haproxy(plan.new_text).changed is False  # idempotent


def test_haproxy_cli_dry_run_and_write(tmp_path, capsys):
    """--haproxy works like --nginx: dry run by default, --write keeps a .bak."""
    from qready import cli

    cfg = tmp_path / "haproxy.cfg"
    cfg.write_text(HAPROXY)
    assert cli.main(["migrate", "tls-groups", "--haproxy", str(cfg)]) == 0
    assert cfg.read_text() == HAPROXY and "tls-groups/haproxy" in capsys.readouterr().out
    assert cli.main(["migrate", "tls-groups", "--haproxy", str(cfg), "--write"]) == 0
    assert "X25519MLKEM768" in cfg.read_text() and (tmp_path / "haproxy.cfg.bak").read_text() == HAPROXY
