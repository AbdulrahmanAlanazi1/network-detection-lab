"""The session set must be repeatable and give every session its own subnet."""

from lab.make_sessions import plan_for


def test_sessions_get_distinct_subnets():
    nets = [plan_for("dev", i, 900).net for i in range(12)]
    assert len(set(nets)) == 12


def test_every_third_session_is_normal():
    kinds = [plan_for("dev", i, 900).kind for i in range(9)]
    assert kinds[0] == "normal" and kinds[3] == "normal"
    assert kinds[1] == "attack" and kinds[2] == "attack"


def test_dev_and_test_differ():
    assert plan_for("dev", 0, 900).seed != plan_for("test", 0, 900).seed
