#!/bin/sh
# Usage: docker run --rm -v "$PWD":/src:ro -v "$OUT":/out debian:trixie sh /src/bench/tls_vs_sslscan.sh
# Inside debian:trixie: start the qready TLS lab, scan each server with qready and with sslscan.
set -e
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends openssl sslscan python3 python3-venv ca-certificates >/dev/null
cp -r /src /q && cd /q && rm -rf .venv lab/out
python3 -m venv /v && . /v/bin/activate && pip install -q -e . >/dev/null
openssl version > /out/versions.txt; sslscan --version | head -3 >> /out/versions.txt 2>&1 || true
lab/pki.sh >/dev/null 2>&1
python lab/servers.py start
sleep 2
for p in 44301 44302 44303 44304 44305; do
  sslscan --no-colour --show-certificate 127.0.0.1:$p > /out/sslscan_$p.txt 2>&1 || true
done
qready scan --tls 127.0.0.1:44301 --tls 127.0.0.1:44302 --tls 127.0.0.1:44303 --tls 127.0.0.1:44304 --tls 127.0.0.1:44305 \
  --json /out/qready.json --report /out/qready.md || true
python lab/servers.py stop
