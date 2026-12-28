"""The low-level network actions that attacks and normal users share.

Everything goes to an address the caller passes in, and the caller only ever
has lab addresses (see traffic/safety.py and traffic/targets.py). Keeping the
raw socket and process work here lets the activities be tested without a real
network.
"""

import socket
import struct
import subprocess
import time

CONNECT_TIMEOUT = 1
READ_TIMEOUT = 5


def sleep(seconds):
    """A wrapper so tests can replace the real wait."""
    time.sleep(seconds)


def port_is_open(address, port, timeout=CONNECT_TIMEOUT):
    """Return True if a TCP connection to the port succeeds."""
    with socket.socket() as connection:
        connection.settimeout(timeout)
        return connection.connect_ex((address, port)) == 0


def http_request(address, name, path, method="GET", body=None):
    """Make one HTTP request by hand and return (status, length of body).

    Written with raw sockets, not a client library, so the packets look the
    same whoever sends them and carry no library's own User-Agent.
    """
    lines = [f"{method} {path} HTTP/1.1", f"Host: {name}", "Connection: close"]
    data = b"" if body is None else body.encode()
    if body is not None:
        lines += ["Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(data)}"]
    request = ("\r\n".join(lines) + "\r\n\r\n").encode() + data
    with socket.create_connection((address, 80), timeout=READ_TIMEOUT) as connection:
        connection.sendall(request)
        reply = b""
        while True:
            chunk = connection.recv(4096)
            if not chunk:
                break
            reply += chunk
    head = reply.split(b"\r\n\r\n", 1)[0]
    status = int(head.split()[1]) if head.split() else 0
    return status, len(reply) - len(head) - 4


def dns_query(server, name, qtype=1):
    """Ask a DNS server to resolve a name. Return True if it answered.

    qtype 1 is an address record and qtype 16 is a text record.
    """
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    question += struct.pack(">HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
        connection.settimeout(READ_TIMEOUT)
        connection.sendto(header + question, (server, 53))
        try:
            reply, _ = connection.recvfrom(4096)
        except TimeoutError:
            return False
    return len(reply) >= 12


def ssh_login_fails(address, username, password):
    """Try one SSH password. Return True if the server refused it.

    Uses the ssh client so the real protocol runs and the sensors see a true
    login attempt. The weak lab account only echoes a line, so a rare correct
    guess does nothing.
    """
    script = f"#!/bin/sh\necho '{password}'\n"
    with open("/tmp/ask-pass", "w") as handle:
        handle.write(script)
    import os

    os.chmod("/tmp/ask-pass", 0o700)
    result = subprocess.run(
        ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
         "-o", "ConnectTimeout=5", f"student@{address}", "true"],
        env={**os.environ, "SSH_ASKPASS": "/tmp/ask-pass", "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0"},
        capture_output=True, timeout=20, check=False,
    )  # fmt: skip
    return result.returncode != 0
