"""Cuts a session into the units that every detector is scored on.

One unit is two computers that talked to each other in one 60-second window.
Rules and models are judged on the same units, so their results can be compared.

A pair has no direction here, because one rule reports the server's answer and
the others report the client's request.
"""

from collections import defaultdict

WINDOW = 60  # seconds
AFTER_ATTACK = 300  # trailing features remember five minutes
SCORED = ("attack", "normal")


def pair_of(one, other):
    return tuple(sorted((one, other)))


def record_pair(record):
    """Return the two addresses in a Zeek record, or None if it has none."""
    if "id.orig_h" not in record:
        return None
    return pair_of(record["id.orig_h"], record["id.resp_h"])


def session_start(records):
    """The time of the first record between two computers. Windows count from here."""
    return min(r["ts"] for r in records if record_pair(r))


def window_of(time, start):
    return int((time - start) // WINDOW)


def active_windows(records):
    """Return every (pair, window number) in which the pair did something, in order."""
    start = session_start(records)
    return sorted({(record_pair(r), window_of(r["ts"], start)) for r in records if record_pair(r)})


def truth(units, labels, start):
    """Say what each unit really was, from the answer key.

    Returns {unit: (side, label)}. The side is one of:

    attack    the pair's attack was running during the window
    normal    nothing but normal use
    after     in the five minutes after the pair's attack, when trailing
              features still remember it
    lookup    other traffic of an attacking client, such as looking up the
              shop's name, which is neither clearly attack nor normal use

    Only attack and normal are scored.
    """
    by_pair = defaultdict(list)
    attackers = {}
    for label in labels:
        by_pair[pair_of(label["source"], label["destination"])].append(label)
        if label["kind"] == "attack":
            attackers[label["source"]] = label

    result = {}
    for unit in units:
        pair, number = unit
        low = start + number * WINDOW
        high = low + WINDOW
        side, found = "normal", None
        for label in by_pair[pair]:
            running = label["start_epoch"] < high and label["end_epoch"] >= low
            if label["kind"] != "attack":
                if running and side == "normal":
                    found = label
            elif running:
                side, found = "attack", label
            elif (
                side != "attack"
                and low <= label["end_epoch"] + AFTER_ATTACK
                and high > label["end_epoch"]
            ):
                side, found = "after", label
        if not by_pair[pair]:
            attacker = attackers.get(pair[0]) or attackers.get(pair[1])
            if attacker:
                side, found = "lookup", attacker
        result[unit] = (side, found)
    return result


def unit_of_alert(alert, units, start):
    """Return the unit an alert falls in, or None.

    An alert can come just after the window in which its traffic began. If the
    pair has no unit at that moment, it belongs to the pair's last one before.
    """
    pair = pair_of(alert["source"], alert["destination"])
    number = window_of(alert["time"], start)
    earlier = [n for p, n in units if p == pair and n <= number]
    return (pair, max(earlier)) if earlier else None
