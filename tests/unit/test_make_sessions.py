"""The session set must be repeatable and give every session its own subnet."""

from collections import Counter

from lab.make_sessions import plan_for
from traffic.attacks import ATTACKS


def test_sessions_get_distinct_subnets():
    nets = [plan_for("dev", i, 900).net for i in range(12)]
    assert len(set(nets)) == 12


def test_every_third_development_session_is_normal():
    kinds = [plan_for("dev", i, 900).kind for i in range(9)]
    assert kinds[0] == "normal" and kinds[3] == "normal"
    assert kinds[1] == "attack" and kinds[2] == "attack"


def test_dev_and_test_differ():
    assert plan_for("dev", 0, 900).seed != plan_for("test", 0, 900).seed


def test_the_test_set_is_balanced():
    plans = [plan_for("test", index, 900) for index in range(24)]
    assert Counter(plan.kind for plan in plans) == {"normal": 12, "attack": 12}
    counts = Counter()
    for plan in plans:
        attacks = [e for e in plan.episodes if e.kind == "attack"]
        if plan.kind == "attack":
            assert sorted(e.name for e in attacks) == sorted(ATTACKS)
            assert Counter(e.version for e in attacks) == {"loud": 3, "quiet": 3}
        counts.update((e.name, e.version) for e in attacks)
    assert set(counts.values()) == {6} and len(counts) == 12


def test_no_test_session_repeats_a_development_seed():
    seeds = [plan_for(stage, i, 900).seed for stage in ("dev", "test") for i in range(24)]
    assert len(set(seeds)) == 48
