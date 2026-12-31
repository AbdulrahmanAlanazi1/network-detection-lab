# v2.0 extensions and follow-up experiments

The published v1.0 experiment (`detectors-frozen`, `v1.0`) remains untouched:
`rules/`, `ml/frozen/`, `data/tables/dev.csv`, `data/tables/test.csv`, and
[docs/results/README.md](results/README.md) are preserved as originally frozen.

The extensions below build on what v1.0 revealed without altering those frozen
results.

## 1. Hybrid detectors and threshold stability

Run `make v2-study` (see [evaluation/v2_study.py](../evaluation/v2_study.py)) to
reproduce [docs/results/v2-hybrids-and-models.md](results/v2-hybrids-and-models.md):

- **Hybrid (`Rules OR Random forest (strict)`):** catches **36 of 36** loud
  attacks and **22 of 36** quiet attacks with **28 false alarms** (80.6%
  precision), compared to 22 false alarms for rules alone (12 quiet caught) and
  72 false alarms for the equal-budget random forest.
- **Unseen-attack recovery:** when an attack type is withheld from training,
  standalone random forest catches **0 of 72**, while `Rules OR Random forest`
  catches **48 of 72** (all rule-covered attacks).
- **Simpler and calibrated models:** `LogisticRegression`,
  `HistGradientBoostingClassifier`, and sigmoid-calibrated `RandomForestClassifier`
  are trained on `dev.csv` only and scored on `test.csv`. Sigmoid calibration
  lifts strict-budget loud catches from 29 to 35 of 36 (11 false alarms), while
  all four models show +3.7 to +4.3 percentage points of false-alarm drift at
  the equal budget due to small-sample normal traffic shifts.

## 2. Post-freeze lab and telemetry fixes

- **SSH `auth_success` detection:** [rules_v2/zeek/ssh-auth.zeek](../rules_v2/zeek/ssh-auth.zeek)
  tracks SSH sessions without Zeek's `auth_success` estimate over a 10-minute
  window and clears counts on successful login. Tested against the recorded
  captures in `tests/rules/test_v2_rules.py`: alerts on `ssh-guess-loud` and
  stays silent on `ssh-job` and `ssh-login`. Matching ML features
  (`ssh_unauth_5m`, `ssh_auth_success_share_5m`) live in
  `describe_ssh_auth()` in [ml/features.py](../ml/features.py).
- **Variable-length quiet DNS labels:** `dns_exfil(..., vary_length=True)` in
  [traffic/attacks.py](../traffic/attacks.py) randomises quiet DNS subdomain
  lengths between 6 and 24 characters instead of always using 8 characters,
  closing the lab shortcut documented in [docs/ml/features.md](ml/features.md).
- **Optional HTTPS mode for TLS ablations:** [lab/target/app.py](../lab/target/app.py)
  accepts `--cert` and `--key` to serve the shop over TLS so future sessions can
  measure how plaintext HTTP rules degrade under encryption while Zeek metadata
  remains visible.

## 3. SOC integration and external capture scoring

- **Score any capture (`make score-sample`):**
  [evaluation/score_pcap.py](../evaluation/score_pcap.py) runs the frozen
  Suricata rules, Zeek scripts, and ML detectors against any saved `.pcap` file
  (including public datasets such as CIC-IDS2017 for cross-dataset domain-shift
  testing) without needing labels.
- **ECS NDJSON export:** pass `--ecs-out out/alerts.ndjson` to emit Elastic
  Common Schema (ECS 8.11.0) alerts tagged with MITRE ATT&CK technique IDs.
- **Sigma rule equivalents:** [docs/detections/sigma/](detections/sigma/)
  provides six SIEM-portable Sigma rules matching the lab's six attack types.
