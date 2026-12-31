"""Proves that TLS blinds plaintext HTTP rules while Zeek still logs metadata.

Sends the exact same SQL injection payload to lab/target/app.py once over HTTP
and once over HTTPS inside isolated containers, captures each exchange with
tcpdump, and runs the frozen Suricata and Zeek containers on both captures:

- Over HTTP: Suricata rule 1000003 fires and Zeek logs HTTP records.
- Over HTTPS: Suricata rule 1000003 sees nothing and Zeek logs no HTTP records,
  but Zeek still records the TCP connection and TLS handshake (ssl.log).
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from detect.sensors import suricata_alerts, zeek_records

pytestmark = pytest.mark.docker

SQLI_PATH = "/search?q=x%27+UNION+SELECT+username%2C+password+FROM+users+--"


def make_self_signed_cert(folder):
    cert = folder / "cert.pem"
    key = folder / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=shop.lab",
        ],
        check=True, capture_output=True,
    )  # fmt: skip
    return cert, key


def capture_sqli(folder, use_tls):
    """Run the lab shop and send one SQL injection request, returning the pcap path."""
    name = "https.pcap" if use_tls else "http.pcap"
    port = 443 if use_tls else 80
    tls_args = "--cert /work/cert.pem --key /work/key.pem" if use_tls else ""
    client_py = (
        f"import http.client, ssl; "
        f"conn = http.client.HTTPSConnection('127.0.0.1', {port}, "
        f"context=ssl._create_unverified_context()) if {use_tls!r} "
        f"else http.client.HTTPConnection('127.0.0.1', {port}); "
        f"conn.request('GET', {SQLI_PATH!r}, headers={{'Host': 'shop.lab'}}); "
        f"resp = conn.getresponse(); body = resp.read().decode(); conn.close(); "
        f"assert resp.status == 200 and 'lab-alice-pass' in body, (resp.status, body)"
    )
    script = (
        f"tcpdump -i lo -n -U -w /work/{name} port {port} >/dev/null 2>&1 & "
        f"CAP=$!; "
        f"python3 /app.py --address 127.0.0.1 --port {port} {tls_args} >/dev/null 2>&1 & "
        f"SRV=$!; "
        f"sleep 1; "
        f"python3 -c {client_py!r}; "
        f"sleep 1; "
        f"kill $SRV $CAP 2>/dev/null || true; "
        f"wait $CAP 2>/dev/null || true"
    )
    command = [
        "docker", "run", "--rm", "--network", "none",
        "--cap-add", "NET_RAW", "--cap-add", "NET_BIND_SERVICE",
        "--volume", f"{Path(folder).resolve()}:/work",
        "--entrypoint", "sh", "detection-lab/target", "-c", script,
    ]  # fmt: skip
    result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr
    return Path(folder) / name


def test_tls_blinds_http_sqli_rule_but_preserves_zeek_metadata(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    make_self_signed_cert(tmp_path)

    http_pcap = capture_sqli(tmp_path, use_tls=False)
    https_pcap = capture_sqli(tmp_path, use_tls=True)

    http_rules = {alert["rule"] for alert in suricata_alerts(http_pcap)}
    https_rules = {alert["rule"] for alert in suricata_alerts(https_pcap)}
    assert "1000003" in http_rules
    assert "1000003" not in https_rules

    http_logs = {record["log"] for record in zeek_records(http_pcap)}
    https_logs = {record["log"] for record in zeek_records(https_pcap)}
    assert "http" in http_logs
    assert "http" not in https_logs
    assert {"conn", "ssl"} <= https_logs
