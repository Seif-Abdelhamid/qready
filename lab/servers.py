"""Start the lab's TLS servers on 127.0.0.1 with ``openssl s_server`` (needs OpenSSL >= 3.5).

Each server stands for a state real estates are in during a PQC migration:

| port  | name      | key exchange offered          | certificate                 |
|-------|-----------|-------------------------------|-----------------------------|
| 44301 | classic   | X25519, P-256 only            | ECDSA P-256 (RSA chain)     |
| 44302 | pqc       | X25519MLKEM768 + X25519       | ML-DSA-65 (ML-DSA chain)    |
| 44303 | hybridkex | X25519MLKEM768 + X25519       | ECDSA P-256 (RSA chain)     |
| 44304 | expiring  | X25519MLKEM768 + X25519       | ECDSA P-256, 5 days left    |
| 44305 | tls12     | TLS 1.2 only, P-256           | RSA-2048                    |

Usage: ``python lab/servers.py start|stop`` (PIDs in lab/out/servers.json).
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

OUT = Path(__file__).resolve().parent / "out"
PKI = OUT / "pki"
STATE = OUT / "servers.json"
OPENSSL = os.environ.get("OPENSSL", "openssl")

SERVERS = {
    "classic": (44301, "classic.lab", ["-groups", "X25519:P-256"]),
    "pqc": (44302, "pqc.lab", ["-groups", "X25519MLKEM768:X25519"]),
    "hybridkex": (44303, "hybridkex.lab", ["-groups", "X25519MLKEM768:X25519"]),
    "expiring": (44304, "expiring.lab", ["-groups", "X25519MLKEM768:X25519"]),
    "tls12": (44305, "tls12.lab", ["-tls1_2", "-groups", "P-256"]),
}


def _wait(port: int, seconds: float = 10.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def start() -> dict[str, int]:
    """Start every server; return name -> pid."""
    stop()
    pids = {}
    for name, (port, leaf, extra) in SERVERS.items():
        cmd = [
            OPENSSL,
            "s_server",
            "-accept",
            f"127.0.0.1:{port}",
            "-cert",
            str(PKI / f"{leaf}.chain.pem"),
            "-key",
            str(PKI / f"{leaf}.key"),
            "-www",
            "-quiet",
            *extra,
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        if not _wait(port):
            proc.kill()
            raise RuntimeError(f"{name} did not start on {port}")
        pids[name] = proc.pid
    STATE.write_text(json.dumps(pids))
    return pids


def stop() -> None:
    """Stop servers recorded by a previous start()."""
    if not STATE.exists():
        return
    for pid in json.loads(STATE.read_text()).values():
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pid, signal.SIGTERM)
    STATE.unlink()


def targets() -> list[str]:
    """Host:port strings for every lab server."""
    return [f"127.0.0.1:{port}" for port, _, _ in SERVERS.values()]


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else "start"
    if action == "start":
        print(json.dumps(start()))
    elif action == "stop":
        stop()
    else:
        sys.exit("usage: servers.py start|stop")
