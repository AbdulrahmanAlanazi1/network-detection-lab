# Archived v1.0 test results

Snapshot of the frozen v1.0 results (tagged `detectors-frozen` and `v1.0`,
reproduced in `v1.2`) kept here so the v2.0 experiment can be compared directly
against v1.0 after recording new v2.0 sessions.

## v1.0 setup
- 20 development sessions (15 minutes each), 24 held-out test sessions (12 attack, 12 normal; 211 attack windows, 637 normal windows)
- 19 Zeek features (did not use Zeek's `ssh.log` `auth_success` estimate)
- 7 detection rules (Suricata + Zeek, no `auth_success` SSH rule)
- Quiet DNS exfiltration used fixed 8-character subdomain labels

## v1.0 headline numbers

| Detector | Loud caught | Quiet caught | False alarms | Normal flagged | Precision | Recall | Average precision |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Rules | 36 of 36 | 12 of 36 | 22 | 3.5% | 76.1% | 33.2% | n/a |
| Baseline, equal | 30 of 36 | 12 of 36 | 25 | 3.9% | 76.6% | 38.9% | 0.57 |
| Isolation Forest, equal | 30 of 36 | 14 of 36 | 66 | 10.4% | 56.6% | 40.8% | 0.50 |
| Random forest, equal | 36 of 36 | 31 of 36 | 72 | 11.3% | 68.0% | 72.5% | 0.81 |
| Random forest, strict | 29 of 36 | 22 of 36 | 9 | 1.4% | 92.0% | 49.3% | 0.81 |
| Random forest, matched to rules | 34 of 36 | 23 of 36 | 21 | 3.3% | n/a | n/a | 0.81 |
| Rules OR Random forest (strict) | 36 of 36 | 22 of 36 | 28 | 4.4% | 80.6% | 55.0% | n/a |

## v1.0 quiet attacks caught by type

| Attack (quiet) | Rules | Random forest, equal | Random forest, strict |
| --- | --- | --- | --- |
| dns-exfil | 0 of 6 | 6 of 6 | 6 of 6 |
| page-discovery | 0 of 6 | 6 of 6 | 3 of 6 |
| port-scan | 6 of 6 | 6 of 6 | 6 of 6 |
| sql-injection | 6 of 6 | 6 of 6 | 6 of 6 |
| ssh-guess | 0 of 6 | 3 of 6 | 1 of 6 |
| web-beacon | 0 of 6 | 4 of 6 | 0 of 6 |

## v1.0 unseen attack types and key known flaws
- Random forest trained without each attack type: **0 of 72** caught (`Rules OR Random forest`: **48 of 72**).
- Slow SSH password guessing missed by every rule and half the random forest runs, while scheduled SSH jobs caused 26 of 72 random forest false alarms.
- Quiet DNS exfiltration used fixed 8-character labels (single-feature ROC AUC 1.00).
