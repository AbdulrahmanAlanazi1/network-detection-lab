"""The sums behind every result. Each detector goes through the same functions.

A detector is only a list of yes or no, one for each row of the table: did it
flag this window? For the rules the answer is whether any alert fell in it.
"""

from collections import Counter, defaultdict

import numpy as np

RESAMPLES = 2000


def sides(rows):
    """Return two lists of yes or no: is it an attack window, is it a normal one."""
    side = np.array([row["side"] for row in rows])
    return side == "attack", side == "normal"


def episodes(rows, flagged):
    """Return {(session, episode): {activity, version, caught, delay}} for attacks.

    delay is the time from the start of the attack to the first alert. A rule
    alerts at once, but a model can only judge a window when it is over.
    """
    found = {}
    for row, flag in zip(rows, flagged["flags"], strict=True):
        if row["side"] != "attack":
            continue
        episode = found.setdefault(
            (row["session"], row["episode"]),
            {
                "activity": row["activity"],
                "version": row["version"],
                "caught": False,
                "delay": None,
            },
        )
        if flag:
            moment = row["first_alert"] if flagged["immediate"] else row["window_end"]
            episode["caught"] = True
            episode["delay"] = moment if episode["delay"] is None else min(episode["delay"], moment)
    return found


def tally(found, **wanted):
    """Count (caught, all) episodes that match, for example version="quiet"."""
    mine = [e for e in found.values() if all(e[key] == value for key, value in wanted.items())]
    return sum(e["caught"] for e in mine), len(mine)


def false_alarm_sources(rows, flags):
    """Count the flagged normal windows by what the user was doing."""
    return Counter(
        row["activity"] for row, flag in zip(rows, flags, strict=True)
        if flag and row["side"] == "normal"
    )  # fmt: skip


def normal_hours(rows):
    """Return the hours recorded in the sessions that have no attacks at all."""
    lengths = {r["session"]: r["session_seconds"] for r in rows if r["session_kind"] == "normal"}
    return sum(lengths.values()) / 3600


def alarms_per_hour(rows, flags):
    """False alarms per hour, in the sessions that have no attacks at all."""
    alarms = sum(
        bool(flag) for row, flag in zip(rows, flags, strict=True) if row["session_kind"] == "normal"
    )
    return alarms / normal_hours(rows)


def resampled_sessions(rows, seed=1, times=RESAMPLES):
    """Draw whole sessions at random, again and again, and return how often each came up.

    Windows from one session are alike, so drawing single windows would make
    the results look more certain than they are. Attack sessions and normal
    sessions are drawn separately, to keep the mix.
    """
    kinds = {row["session"]: row["session_kind"] for row in rows}
    names = sorted(kinds)
    random = np.random.default_rng(seed)
    weights = np.zeros((times, len(names)), dtype=int)
    for kind in sorted(set(kinds.values())):
        members = [i for i, name in enumerate(names) if kinds[name] == kind]
        draws = random.choice(members, (times, len(members)))
        for column in range(len(members)):
            np.add.at(weights, (np.arange(times), draws[:, column]), 1)
    return names, weights


def interval(rows, part, whole):
    """Return the 95% interval of sum(part) / sum(whole) when sessions are resampled.

    part and whole are {session: count}.
    """
    names, weights = resampled_sessions(rows)
    top = weights @ np.array([part.get(name, 0) for name in names])
    bottom = weights @ np.array([whole.get(name, 0) for name in names])
    ratios = top[bottom > 0] / bottom[bottom > 0]
    return tuple(np.percentile(ratios, [2.5, 97.5]))


def per_session(rows, chosen):
    """Count the chosen rows in each session."""
    return Counter(row["session"] for row, take in zip(rows, chosen, strict=True) if take)


def true_alert_share(caught_share, false_share, attack_share):
    """If attacks are this rare, what share of the alerts would be real?

    This is Bayes' rule: real alerts divided by all alerts.
    """
    real = caught_share * attack_share
    false = false_share * (1 - attack_share)
    return real / (real + false) if real + false else 0.0


def highest_rate_not_ruled_out(windows):
    """With no false alarm in this many windows, the true rate could still be this high.

    This is the "rule of three", for 95% confidence.
    """
    return 3 / windows


def lowest_likely_share(caught, whole, z=1.96):
    """The lower end of the 95% Wilson interval for "caught out of whole"."""
    share = caught / whole
    middle = share + z * z / (2 * whole)
    spread = z * np.sqrt(share * (1 - share) / whole + z * z / (4 * whole * whole))
    return (middle - spread) / (1 + z * z / whole)


def threshold_for_alarms(scores, normal, alarms):
    """Return the threshold at which at most this many normal windows are flagged."""
    highest_first = np.sort(scores[normal])[::-1]
    return highest_first[alarms] if alarms < len(highest_first) else -np.inf


def median_delays(found):
    """Return {version: median seconds to the first alert}, over the caught attacks."""
    delays = defaultdict(list)
    for episode in found.values():
        if episode["caught"]:
            delays[episode["version"]].append(episode["delay"])
    return {version: float(np.median(times)) for version, times in delays.items()}
