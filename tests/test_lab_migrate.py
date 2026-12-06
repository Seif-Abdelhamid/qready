"""Lab validation of the tls-groups migration recipe: before/after handshakes on real servers.

1. OpenSSL level (always in the lab): nginx passes ``ssl_ecdh_curve`` to OpenSSL as the group list, so an
   ``openssl s_server`` started with the old list and then the proposed list shows exactly what nginx would
   negotiate.
2. nginx level (when nginx is installed, e.g. the CI lab job): a real nginx is configured with the classical
   list, migrated with ``qready migrate tls-groups --write``, reloaded, and probed again.

Both check the two things that matter: hybrid ML-KEM is negotiated afterwards, and a classical-only client still
connects. Localhost only.
"""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from qready import cli
from qready.migrate import plan_nginx
from qready.tlsprobe import probe

ROOT = Path(__file__).resolve().parents[1]
PKI = ROOT / "lab" / "out" / "pki"
OPENSSL = os.environ.get("OPENSSL", "openssl")
pytestmark = [
    pytest.mark.lab,
    pytest.mark.skipif(os.environ.get("QREADY_LAB") != "1", reason="set QREADY_LAB=1 to run the lab"),
]

CONF = """\
worker_processes 1;
daemon on;
pid {tmp}/nginx.pid;
error_log {tmp}/error.log;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path {tmp}/cb;
    proxy_temp_path {tmp}/px;
    fastcgi_temp_path {tmp}/fc;
    uwsgi_temp_path {tmp}/uw;
    scgi_temp_path {tmp}/sc;
    server {{
        listen 127.0.0.1:{port} ssl;
        ssl_certificate     {pki}/classic.lab.chain.pem;
        ssl_certificate_key {pki}/classic.lab.key;
        ssl_protocols TLSv1.2;
        ssl_ecdh_curve X25519:prime256v1;
        return 200 "ok";
    }}
}}
"""


@pytest.fixture(scope="module")
def pki():
    if not (PKI / "classic.lab.chain.pem").exists():
        env = {**os.environ, "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}"}
        subprocess.run(["bash", "lab/pki.sh"], cwd=ROOT, check=True, env=env)
    return PKI


def _wait(port: int) -> None:
    import socket

    for _ in range(50):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"nothing listening on {port}")


def _classical_client_ok(port: int) -> bool:
    res = subprocess.run(
        [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-groups", "X25519"],
        input="",
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return "Cipher is" in res.stdout and "(NONE)" not in res.stdout


def _s_server(pki, port: int, groups: str, tls12_only: bool) -> subprocess.Popen:
    cmd = [
        OPENSSL,
        "s_server",
        "-accept",
        f"127.0.0.1:{port}",
        "-cert",
        str(pki / "classic.lab.chain.pem"),
        "-key",
        str(pki / "classic.lab.key"),
        "-groups",
        groups,
        "-www",
        "-quiet",
    ]
    if tls12_only:
        cmd.append("-tls1_2")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _wait(port)
    return proc


def test_recipe_groups_at_openssl_level(pki):
    plan = plan_nginx(CONF.format(tmp="/tmp/x", port=1, pki=pki))
    before = "X25519:prime256v1"
    after = next(c.after for c in plan.changes if c.kind == "prepend-hybrid-group").split("ssl_ecdh_curve", 1)[1].strip(" ;")
    assert after == "X25519MLKEM768:X25519:prime256v1"
    port = 44391
    old = _s_server(pki, port, before, tls12_only=True)
    try:
        assert not probe(f"127.0.0.1:{port}", openssl=OPENSSL).pqc_supported
    finally:
        old.terminate()
        old.wait(10)
    new = _s_server(pki, port, after, tls12_only=False)
    try:
        ep = probe(f"127.0.0.1:{port}", openssl=OPENSSL)
        assert ep.pqc_supported and ep.handshakes["pqc"].group == "X25519MLKEM768"
        assert _classical_client_ok(port)
    finally:
        new.terminate()
        new.wait(10)


@pytest.mark.skipif(shutil.which("nginx") is None, reason="nginx not installed (the CI lab job installs it)")
def test_recipe_on_real_nginx(pki, tmp_path):
    port = 44392
    conf = tmp_path / "nginx.conf"
    conf.write_text(CONF.format(tmp=tmp_path, port=port, pki=pki))
    nginx = shutil.which("nginx")
    subprocess.run([nginx, "-p", str(tmp_path), "-c", str(conf)], check=True, timeout=30)
    try:
        _wait(port)
        before = probe(f"127.0.0.1:{port}", openssl=OPENSSL)
        assert before.reachable and not before.pqc_supported
        assert cli.main(["migrate", "tls-groups", "--nginx", str(conf), "--write", "--plan", str(tmp_path / "plan.json")]) == 0
        subprocess.run([nginx, "-p", str(tmp_path), "-c", str(conf), "-t"], check=True, timeout=30)
        subprocess.run([nginx, "-p", str(tmp_path), "-c", str(conf), "-s", "reload"], check=True, timeout=30)
        for _ in range(30):
            after = probe(f"127.0.0.1:{port}", openssl=OPENSSL)
            if after.pqc_supported:
                break
            time.sleep(0.2)
        assert after.pqc_supported and after.handshakes["pqc"].group == "X25519MLKEM768"
        assert after.handshakes["default"].protocol == "TLSv1.3"
        # a reload is graceful: old workers finish and exit, so one connection can land on a closing worker
        assert any(_classical_client_ok(port) or time.sleep(0.3) for _ in range(10))
    finally:
        subprocess.run([nginx, "-p", str(tmp_path), "-c", str(conf), "-s", "stop"], check=False, timeout=30)


HAPROXY_CONF = """\
global
    ssl-default-bind-curves X25519:P-256
    ssl-default-bind-options ssl-max-ver TLSv1.2
defaults
    mode http
    timeout connect 2s
    timeout client 5s
    timeout server 5s
frontend https
    bind 127.0.0.1:{port} ssl crt {pem}
    http-request return status 200 content-type text/plain string ok
"""


@pytest.mark.skipif(shutil.which("haproxy") is None, reason="haproxy not installed (the CI lab job installs it)")
def test_recipe_on_real_haproxy(pki, tmp_path):
    """Before: classical only. After qready migrate --write and a restart: hybrid negotiated, classical still works."""
    port = 44393
    pem = tmp_path / "site.pem"
    pem.write_text((pki / "classic.lab.chain.pem").read_text() + (pki / "classic.lab.key").read_text())
    cfg = tmp_path / "haproxy.cfg"
    cfg.write_text(HAPROXY_CONF.format(port=port, pem=pem))
    haproxy = shutil.which("haproxy")

    def start():
        subprocess.run([haproxy, "-c", "-f", str(cfg)], check=True, capture_output=True, timeout=30)
        proc = subprocess.Popen([haproxy, "-db", "-f", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _wait(port)
        return proc

    proc = start()
    try:
        assert not probe(f"127.0.0.1:{port}", openssl=OPENSSL).pqc_supported
    finally:
        proc.terminate()
        proc.wait(10)
    assert cli.main(["migrate", "tls-groups", "--haproxy", str(cfg), "--write"]) == 0
    proc = start()
    try:
        ep = probe(f"127.0.0.1:{port}", openssl=OPENSSL)
        assert ep.pqc_supported and ep.handshakes["pqc"].group == "X25519MLKEM768"
        assert _classical_client_ok(port)
    finally:
        proc.terminate()
        proc.wait(10)
