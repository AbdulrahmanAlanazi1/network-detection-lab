"""Unit tests for v2 SSH authentication features."""

from ml.features import FEATURES, V2_SSH_FEATURES, describe_ssh_auth


def test_v1_feature_list_stays_unchanged():
    assert len(FEATURES) == 19
    for name in V2_SSH_FEATURES:
        assert name not in FEATURES


def test_describe_ssh_auth_separates_guessing_from_scheduled_jobs():
    guessing = [{"log": "ssh", "ts": 10.0 + i * 50} for i in range(6)]
    scheduled = [{"log": "ssh", "ts": 10.0 + i * 50, "auth_success": True} for i in range(6)]

    guess_row = describe_ssh_auth(guessing)
    job_row = describe_ssh_auth(scheduled)

    assert guess_row == {"ssh_unauth_5m": 6, "ssh_auth_success_share_5m": 0.0}
    assert job_row == {"ssh_unauth_5m": 0, "ssh_auth_success_share_5m": 1.0}


def test_describe_ssh_auth_handles_mixed_and_empty_windows():
    mixed = [
        {"log": "ssh", "auth_success": False},
        {"log": "ssh"},
        {"log": "ssh", "auth_success": True},
        {"log": "conn"},
    ]
    assert describe_ssh_auth(mixed) == {
        "ssh_unauth_5m": 2,
        "ssh_auth_success_share_5m": 1 / 3,
    }
    assert describe_ssh_auth([]) == {"ssh_unauth_5m": 0, "ssh_auth_success_share_5m": 0.0}
