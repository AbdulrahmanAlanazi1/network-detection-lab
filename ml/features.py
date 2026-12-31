"""Turns Zeek logs into numbers that describe behaviour.

There is one row for each pair of computers in each 60-second window. Most
features look at that minute. Those ending in _5m look at the five minutes up
to the end of the window, so that slow behaviour is visible too.

No feature is an address, a name, a clock time, a session id or a port number.
A model given those could learn which machine attacked in this lab, and not what
an attack looks like. Message sizes are left out too: every beacon in this lab
has the same size, which says more about the lab than about beacons.

docs/ml/features.md gives the reason for each feature.
"""

from collections import defaultdict
from itertools import pairwise
from urllib.parse import unquote_plus, urlsplit

from evaluation.windows import WINDOW, active_windows, record_pair, session_start

TRAILING = 300  # seconds
FAILED = {"REJ", "S0"}  # Zeek's names for a refused and an unanswered connection

FEATURES = [
    "connections",
    "different_ports",
    "refused_share",
    "web_requests",
    "missing_page_share",
    "different_page_share",
    "longest_search",
    "symbol_share",
    "ssh_sessions",
    "dns_queries",
    "dns_name_length",
    "connections_5m",
    "different_ports_5m",
    "refused_ports_5m",
    "missing_pages_5m",
    "ssh_sessions_5m",
    "dns_characters_5m",
    "average_gap_5m",
    "gap_unevenness_5m",
]


def share(part, whole):
    return part / whole if whole else 0.0


def average(values):
    return share(sum(values), len(values))


def gaps(times):
    """Return the average gap between contacts, and how uneven the gaps are.

    Unevenness is the average distance from the average gap, divided by that
    gap. A timer has 0. With fewer than three gaps nothing can be said about
    evenness, so it counts as fully uneven. With no gap at all, the gap counts
    as the whole five minutes.
    """
    times = sorted(times)
    between = [later - earlier for earlier, later in pairwise(times)]
    if not between:
        return float(TRAILING), 1.0
    mean = average(between)
    if len(between) < 3 or mean == 0:
        return mean, 1.0
    return mean, average([abs(gap - mean) for gap in between]) / mean


def search_text(request):
    """Return the decoded text after the ? in a web address."""
    return unquote_plus(urlsplit(request.get("uri", "")).query)


def symbols(text):
    """The share of characters that are not letters, digits or spaces."""
    return share(sum(not (c.isalnum() or c.isspace()) for c in text), len(text))


def subdomain(query):
    """Return the part of a DNS name in front of its last two labels."""
    return ".".join(query.split(".")[:-2])


def by_log(records):
    logs = defaultdict(list)
    for record in records:
        logs[record["log"]].append(record)
    return logs


def describe(minute, trailing):
    """Work out one row from a pair's records in the window and in five minutes."""
    now, before = by_log(minute), by_log(trailing)
    # The part before the = in ?q=mug is chosen by the shop, not by its user.
    searches = [text.partition("=")[2] for text in map(search_text, now["http"])]
    names = [subdomain(r.get("query", "")) for r in now["dns"]]
    gap, unevenness = gaps([r["ts"] for r in before["conn"]])
    return {
        "connections": len(now["conn"]),
        "different_ports": len({r["id.resp_p"] for r in now["conn"]}),
        "refused_share": share(
            sum(r["conn_state"] in FAILED for r in now["conn"]), len(now["conn"])
        ),
        "web_requests": len(now["http"]),
        "missing_page_share": share(
            sum(r.get("status_code") == 404 for r in now["http"]), len(now["http"])
        ),
        "different_page_share": share(len({r.get("uri") for r in now["http"]}), len(now["http"])),
        "longest_search": max(map(len, searches), default=0),
        "symbol_share": max(map(symbols, searches), default=0.0),
        "ssh_sessions": len(now["ssh"]),
        "dns_queries": len(now["dns"]),
        "dns_name_length": average(list(map(len, names))),
        "connections_5m": len(before["conn"]),
        "different_ports_5m": len({r["id.resp_p"] for r in before["conn"]}),
        "refused_ports_5m": len(
            {r["id.resp_p"] for r in before["conn"] if r["conn_state"] in FAILED}
        ),
        "missing_pages_5m": sum(r.get("status_code") == 404 for r in before["http"]),
        "ssh_sessions_5m": len(before["ssh"]),
        "dns_characters_5m": sum(map(len, {subdomain(r.get("query", "")) for r in before["dns"]})),
        "average_gap_5m": gap,
        "gap_unevenness_5m": unevenness,
    }


V2_SSH_FEATURES = [
    "ssh_unauth_5m",
    "ssh_auth_success_share_5m",
]


def describe_ssh_auth(trailing):
    """Experimental v2 features using Zeek's ssh.log auth_success estimate."""
    ssh = [r for r in trailing if r.get("log") == "ssh"]
    succeeded = sum(r.get("auth_success") is True for r in ssh)
    unauth = len(ssh) - succeeded
    return {
        "ssh_unauth_5m": unauth,
        "ssh_auth_success_share_5m": share(succeeded, len(ssh)),
    }


def feature_rows(records):
    """Return {(pair, window number): {feature: value}} for one session."""
    start = session_start(records)
    by_pair = defaultdict(list)
    for record in records:
        if record_pair(record):
            by_pair[record_pair(record)].append(record)
    rows = {}
    for pair, number in active_windows(records):
        low = start + number * WINDOW
        high = low + WINDOW
        trailing = [r for r in by_pair[pair] if high - TRAILING <= r["ts"] < high]
        minute = [r for r in trailing if r["ts"] >= low]
        rows[(pair, number)] = describe(minute, trailing)
    return rows
