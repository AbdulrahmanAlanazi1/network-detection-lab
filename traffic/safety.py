"""Checks that must pass before any attack starts.

An attack is refused unless all three are true:
  1. the target's name leads only to addresses inside the lab network
  2. there is no route to the internet
  3. the computer running the lab does not answer from the lab network
"""

import errno
import ipaddress
import socket

LAB_NETWORK = ipaddress.ip_network("10.77.0.0/16")
TARGET_NAME = "shop.lab"

# Well-known public DNS servers. We only try to connect; nothing is sent.
OUTSIDE = [
    (socket.AF_INET, "1.1.1.1", 443),
    (socket.AF_INET, "8.8.8.8", 53),
    (socket.AF_INET6, "2606:4700:4700::1111", 443),
]
TIMEOUT = 4

# "There is no route" is the only safe answer. A timeout or a refused
# connection means packets may have left the lab.
NO_ROUTE = {errno.ENETUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}


class UnsafeError(Exception):
    """The lab is not isolated, so attacks must not run."""


def connection_error(family, address, port):
    """Try to connect. Return None if it worked, or the error number if not."""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(TIMEOUT)
            connection.connect((address, port))
    except TimeoutError:
        return errno.ETIMEDOUT
    except OSError as error:
        return error.errno
    return None


def check_target(name=TARGET_NAME):
    """Return the target's address, or refuse if any address is outside the lab."""
    try:
        results = socket.getaddrinfo(name, 80, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise UnsafeError(f"cannot find an address for {name}: {error}") from error
    addresses = sorted({result[4][0] for result in results})
    for address in addresses:
        if ipaddress.ip_address(address) not in LAB_NETWORK:
            raise UnsafeError(f"{name} leads to {address}, outside {LAB_NETWORK}")
    return addresses[0]


def check_no_internet():
    for family, address, port in OUTSIDE:
        error = connection_error(family, address, port)
        if error not in NO_ROUTE:
            result = "connected" if error is None else errno.errorcode.get(error, error)
            raise UnsafeError(f"there may be a route to {address} ({result})")


def check_host_is_hidden(target_address):
    """The host would normally use the first address of the lab's subnet."""
    subnet = ipaddress.ip_network(f"{target_address}/24", strict=False)
    host = str(subnet[1])
    error = connection_error(socket.AF_INET, host, 80)
    # Nobody owns the address, so nothing answers at all.
    if error not in {errno.EHOSTUNREACH, errno.ETIMEDOUT}:
        raise UnsafeError(f"the host answers at {host}")


def require_safe_lab():
    """Run every check. Return the target's address or raise UnsafeError."""
    address = check_target()
    check_no_internet()
    check_host_is_hidden(address)
    return address
