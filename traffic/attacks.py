"""The attacks. Each one can only be aimed at the lab's own target.

There is no option to choose a target, and traffic/client.py runs the safety
checks before it calls anything here.
"""

import socket

CONNECT_TIMEOUT = 1


def port_scan(address, rng):
    """T1046 Network Service Discovery (ATT&CK v20.2), loud version.

    Try to connect to 300 of the first 1024 ports as fast as possible, in a
    random order. Return the open ports found.
    """
    ports = rng.sample(range(1, 1025), 300)
    found = []
    for port in ports:
        with socket.socket() as connection:
            connection.settimeout(CONNECT_TIMEOUT)
            if connection.connect_ex((address, port)) == 0:
                found.append(port)
    return sorted(found)


ATTACKS = {"port-scan": port_scan}
