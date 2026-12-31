# v2.0 follow-up study: hybrid detectors and budget stability

Written by `python3 -m evaluation.v2_study` using the saved v1.0 tables
(`data/tables/dev.csv` and `data/tables/test.csv`) and the frozen v1.0 models.
This is a post-freeze follow-up analysis; the published v1.0 numbers in
[README.md](README.md) remain untouched.

## 1. Hybrid detectors (Rules OR ML)

Rules and supervised ML fail in opposite ways. Combining the frozen rules with a
strict ML threshold keeps fast, explainable rule coverage while catching quiet
variations of known attacks at a lower false-alarm cost than running the equal
random forest alone.

| Detector | Loud caught | Quiet caught | False alarms | Normal flagged | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- |
| Rules | 36 of 36 | 12 of 36 | 22 | 3.5% | 76.1% | 33.2% |
| Random forest (strict) | 29 of 36 | 22 of 36 | 9 | 1.4% | 92.0% | 49.3% |
| Random forest (equal) | 36 of 36 | 31 of 36 | 72 | 11.3% | 68.0% | 72.5% |
| Rules OR Isolation Forest (strict) | 36 of 36 | 12 of 36 | 25 | 3.9% | 73.7% | 33.2% |
| Rules OR Random forest (strict) | 36 of 36 | 22 of 36 | 28 | 4.4% | 80.6% | 55.0% |
| Rules OR Random forest (equal) | 36 of 36 | 31 of 36 | 90 | 14.1% | 63.1% | 73.0% |

### Unseen attack types (leave-one-attack-type-out)

When each attack type is held out of random forest training:

- Equal budget: standalone random forest caught **0 of 72**;
  `Rules OR Random forest` caught **48 of 72**.
- Strict budget: standalone random forest caught **0 of 72**;
  `Rules OR Random forest` caught **48 of 72**.

Combining rules with ML removes the total blind spot on rule-covered attack
types without needing training examples of those attacks.

## 2. Simpler and calibrated models (threshold stability)

All additional models below are fitted on `data/tables/dev.csv` only, with
thresholds chosen from 10-fold out-of-session scores at the same dev budgets
(7.3% equal and 1.0% strict), then
scored once on `data/tables/test.csv`.

| Model | Average precision (95% CI) | Equal: loud / quiet | Equal: false alarms | Strict: loud / quiet | Strict: false alarms |
| --- | --- | --- | --- | --- | --- |
| Random forest (v1 frozen) | 0.81 (0.73 to 0.87) | 36 of 36 / 31 of 36 | 72 (11.3%) | 29 of 36 / 22 of 36 | 9 (1.4%) |
| Logistic regression | 0.58 (0.50 to 0.64) | 30 of 36 / 18 of 36 | 70 (11.0%) | 24 of 36 / 10 of 36 | 7 (1.1%) |
| HistGradientBoosting | 0.76 (0.68 to 0.84) | 36 of 36 / 32 of 36 | 71 (11.1%) | 31 of 36 / 18 of 36 | 15 (2.4%) |
| Calibrated random forest | 0.82 (0.74 to 0.87) | 36 of 36 / 30 of 36 | 74 (11.6%) | 35 of 36 / 22 of 36 | 11 (1.7%) |

### False-alarm budget drift (dev target vs. test actual)

| Model | Equal target | Equal actual | Equal drift | Strict target | Strict actual | Strict drift |
| --- | --- | --- | --- | --- | --- | --- |
| Random forest (v1 frozen) | 7.3% | 11.3% | +4.0 pp | 1.0% | 1.4% | +0.4 pp |
| Logistic regression | 7.3% | 11.0% | +3.7 pp | 1.0% | 1.1% | +0.1 pp |
| HistGradientBoosting | 7.3% | 11.1% | +3.9 pp | 1.0% | 2.4% | +1.4 pp |
| Calibrated random forest | 7.3% | 11.6% | +4.3 pp | 1.0% | 1.7% | +0.7 pp |
