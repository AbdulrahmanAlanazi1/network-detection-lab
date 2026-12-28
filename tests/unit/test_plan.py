"""A plan must be repeatable, fit the session, and hide the attackers."""

from traffic.attacks import ATTACKS
from traffic.plan import HOST_RANGE, build_plan


def test_same_seed_gives_the_same_plan():
    a = build_plan("s1", 42, "attack").as_dict()
    b = build_plan("s1", 42, "attack").as_dict()
    assert a == b


def test_different_seed_changes_the_plan():
    a = build_plan("s1", 1, "attack").as_dict()
    b = build_plan("s1", 2, "attack").as_dict()
    assert a["episodes"] != b["episodes"]


def test_normal_sessions_have_no_attacks():
    plan = build_plan("s1", 5, "normal")
    assert plan.episodes
    assert all(e.kind == "normal" for e in plan.episodes)


def test_attack_sessions_have_attacks_and_normal():
    plan = build_plan("s1", 7, "attack")
    kinds = {e.kind for e in plan.episodes}
    assert kinds == {"attack", "normal"}


def test_every_episode_fits_in_the_session():
    plan = build_plan("s1", 9, "attack", duration=900)
    for episode in plan.episodes:
        assert episode.start_offset + episode.estimated_seconds <= 900


def test_attacker_addresses_are_not_special():
    # Attack and normal episodes draw from the same host range, with no overlap.
    plan = build_plan("s1", 11, "attack")
    hosts = [e.source_host for e in plan.episodes]
    assert len(hosts) == len(set(hosts))
    assert all(h in HOST_RANGE for h in hosts)


def test_attacks_carry_their_technique_id():
    plan = build_plan("s1", 13, "attack")
    for episode in plan.episodes:
        if episode.kind == "attack":
            assert episode.technique == ATTACKS[episode.name][1]
            assert episode.version in ("loud", "quiet")
