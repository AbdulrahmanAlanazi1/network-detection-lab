import numpy as np
import pytest

from evaluation import scoring


def row(session="s1", side="normal", kind="normal", episode="ep1", activity="browse", **extra):
    about = {
        "session": session, "side": side, "session_kind": kind, "session_seconds": 900.0,
        "episode": episode, "activity": activity, "version": "loud", "first_alert": 5.0,
        "window_end": 60.0,
    }  # fmt: skip
    return about | extra


def test_episodes_need_one_flag_and_keep_the_earliest_time():
    rows = [
        row(side="attack", window_end=60.0, first_alert=None),
        row(side="attack", window_end=120.0, first_alert=70.0),
        row(side="attack", window_end=180.0, first_alert=130.0),
        row(side="attack", episode="ep2"),
        row(side="normal"),
    ]
    flags = [False, True, True, False, True]
    rules = scoring.episodes(rows, {"flags": flags, "immediate": True})
    model = scoring.episodes(rows, {"flags": flags, "immediate": False})
    assert rules["s1", "ep1"]["delay"] == 70.0
    assert model["s1", "ep1"]["delay"] == 120.0
    assert scoring.tally(rules, version="loud") == (1, 2)
    assert scoring.median_delays(model) == {"loud": 120.0}


def test_windows_after_an_attack_are_never_false_alarms():
    rows = [row(), row(side="after"), row(side="attack")]
    assert scoring.false_alarm_sources(rows, [True, True, True]) == {"browse": 1}


def test_alarms_per_hour_uses_only_sessions_without_attacks():
    rows = [row(), row(), row(session="s2"), row(session="s3", kind="attack")]
    assert scoring.normal_hours(rows) == 0.5
    assert scoring.alarms_per_hour(rows, [True, False, True, True]) == 4.0


def test_resampling_draws_whole_sessions_and_keeps_the_mix():
    rows = [row(session=f"n{i}") for i in range(3)]
    rows += [row(session=f"a{i}", kind="attack") for i in range(5)]
    names, weights = scoring.resampled_sessions(rows, times=50)
    attacks = [name.startswith("a") for name in names]
    assert (weights[:, attacks].sum(axis=1) == 5).all()
    assert (weights.sum(axis=1) == 8).all()


def test_interval_is_wide_when_sessions_disagree_and_zero_when_they_agree():
    rows = [row(session=f"s{i}") for i in range(10)]
    whole = {f"s{i}": 10 for i in range(10)}
    assert scoring.interval(rows, {f"s{i}": 5 for i in range(10)}, whole) == (0.5, 0.5)
    low, high = scoring.interval(rows, {f"s{i}": 10 for i in range(5)}, whole)
    assert low < 0.35 and high > 0.65


def test_rare_attacks_make_most_alerts_false():
    """Worked by hand: 1 real alert for every 99.99 false ones."""
    assert scoring.true_alert_share(1.0, 0.01, 0.0001) == pytest.approx(0.0099, abs=1e-4)
    assert scoring.true_alert_share(0.0, 0.0, 0.0001) == 0


def test_threshold_allows_exactly_the_alarms_it_may():
    scores = np.array([1.0, 2.0, 3.0, 9.0])
    normal = np.array([True, True, True, False])
    assert (scores[normal] > scoring.threshold_for_alarms(scores, normal, 1)).sum() == 1
    assert (scores[normal] > scoring.threshold_for_alarms(scores, normal, 3)).sum() == 3


def test_six_out_of_six_still_leaves_a_lot_of_doubt():
    assert scoring.lowest_likely_share(6, 6) == pytest.approx(0.61, abs=0.005)
    assert scoring.lowest_likely_share(3, 6) == pytest.approx(0.19, abs=0.005)
