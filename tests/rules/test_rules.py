"""Every rule must alert on its attack and stay silent on its lookalike.

The captures in samples/ are cut from the development sessions by
tests/cut_samples.py.
"""

import re
from functools import cache
from pathlib import Path

import pytest

from detect.sensors import RULES, all_alerts

SAMPLES = Path(__file__).parent / "samples"

PORT_SCAN = "1000001"
SSH_GUESSING = "1000002"
SQL_INJECTION = "1000003"
PAGE_DISCOVERY = "1000004"
SLOW_SCAN = "LabScan::Slow_Scan"
DNS_VOLUME = "LabDNS::High_Volume"
BEACON = "LabBeacon::Regular_Requests"

MUST_ALERT = [
    (PORT_SCAN, "port-scan-loud"),
    (SLOW_SCAN, "port-scan-quiet"),
    (SSH_GUESSING, "ssh-guess-loud"),
    (SQL_INJECTION, "sql-injection-loud"),
    (PAGE_DISCOVERY, "page-discovery-loud"),
    (BEACON, "web-beacon-loud"),
    (DNS_VOLUME, "dns-exfil-loud"),
]
MUST_STAY_SILENT = [
    (PORT_SCAN, "admin-sweep"),
    (SLOW_SCAN, "admin-sweep"),
    (SSH_GUESSING, "ssh-login"),
    (SQL_INJECTION, "odd-search"),
    (PAGE_DISCOVERY, "polite-crawler"),
    (BEACON, "app-telemetry"),
    (DNS_VOLUME, "cdn-names"),
]
FILES = {
    SQL_INJECTION: RULES / "suricata" / "web-sqli.rules",
    BEACON: RULES / "zeek" / "beacon.zeek",
}


@cache
def rules_that_fired(sample):
    return {alert["rule"] for alert in all_alerts(SAMPLES / f"{sample}.pcap")}


def expect_failure_if_unwritten(rule):
    """Two detections start as a TODO. Until they are written, they cannot work."""
    if rule in FILES and "TODO(me)" in FILES[rule].read_text():
        pytest.xfail(f"{FILES[rule].name} is not written yet")


@pytest.mark.docker
@pytest.mark.parametrize(("rule", "sample"), MUST_ALERT)
def test_rule_alerts_on_its_attack(rule, sample):
    expect_failure_if_unwritten(rule)
    assert rule in rules_that_fired(sample)


@pytest.mark.docker
@pytest.mark.parametrize(("rule", "sample"), MUST_STAY_SILENT)
def test_rule_ignores_its_lookalike(rule, sample):
    expect_failure_if_unwritten(rule)
    assert rule not in rules_that_fired(sample)


# Things that exist only in this lab. A rule that mentions one of them would be
# recognising the lab instead of the attack.
GIVEAWAYS = re.compile(
    r"10\.77|192\.0\.2|shop\.lab|updates\.lab|syncbox|collector|student|alice"
    r"|(?<!\.)/beacon|/health|/usage|user.agent",
    re.IGNORECASE,
)


@pytest.mark.parametrize("path", sorted(RULES.glob("*/*")), ids=lambda path: path.name)
def test_rule_does_not_mention_the_lab(path):
    assert not GIVEAWAYS.search(path.read_text())
