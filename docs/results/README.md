# Results on the test sessions

Written by `python3 -m evaluation.evaluate`. Do not edit it by hand.

24 sessions: 12 with attacks and 12 with normal use only. One unit is a pair of
computers in one 60-second window. There are 211 attack windows and 637 normal
windows. 60 more windows are left out for every detector: 0 in the five
minutes after an attack by the same pair, and 60 name lookups by attacking
clients, which are neither clearly attack nor normal use.

*Equal* and *strict* are the two false alarm budgets, 7.3% and 1.0% of normal
windows. They and the thresholds were fixed on the development sessions, so the
rates on this page can differ from them. *Equal* is the share that the rules
flagged there.

**This is a small sample.** The brackets hold 95% intervals from drawing whole
sessions again and again. When two intervals overlap widely, this test does
not show which detector is better.

## Attacks caught

An attack counts as caught when at least one of its windows is flagged.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="caught-dark.svg">
  <img src="caught.svg" alt="Attacks caught by each detector at the equal budget">
</picture>

| Attack | Rules | Baseline, equal | Isolation Forest, equal | Random forest, equal | Baseline, strict | Isolation Forest, strict | Random forest, strict |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dns-exfil (loud) | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 |
| dns-exfil (quiet) | 0 of 6 | 0 of 6 | 0 of 6 | 6 of 6 | 0 of 6 | 0 of 6 | 6 of 6 |
| page-discovery (loud) | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 0 of 6 | 6 of 6 |
| page-discovery (quiet) | 0 of 6 | 0 of 6 | 2 of 6 | 6 of 6 | 0 of 6 | 0 of 6 | 3 of 6 |
| port-scan (loud) | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 |
| port-scan (quiet) | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 0 of 6 | 6 of 6 |
| sql-injection (loud) | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 0 of 6 | 0 of 6 | 0 of 6 |
| sql-injection (quiet) | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 0 of 6 | 0 of 6 | 6 of 6 |
| ssh-guess (loud) | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 0 of 6 | 5 of 6 |
| ssh-guess (quiet) | 0 of 6 | 0 of 6 | 0 of 6 | 3 of 6 | 0 of 6 | 0 of 6 | 1 of 6 |
| web-beacon (loud) | 6 of 6 | 0 of 6 | 0 of 6 | 6 of 6 | 0 of 6 | 0 of 6 | 6 of 6 |
| web-beacon (quiet) | 0 of 6 | 0 of 6 | 0 of 6 | 4 of 6 | 0 of 6 | 0 of 6 | 0 of 6 |
| **All loud** | **36 of 36** | **30 of 36** | **30 of 36** | **36 of 36** | **24 of 36** | **12 of 36** | **29 of 36** |
| **All quiet** | **12 of 36** | **12 of 36** | **14 of 36** | **31 of 36** | **6 of 36** | **0 of 36** | **22 of 36** |

| Detector | Loud attacks caught | Quiet attacks caught |
| --- | --- | --- |
| Rules | 100.0% (100.0% to 100.0%) | 33.3% (16.7% to 47.2%) |
| Baseline, equal | 83.3% (75.0% to 91.7%) | 33.3% (16.7% to 47.2%) |
| Isolation Forest, equal | 83.3% (75.0% to 91.7%) | 38.9% (22.2% to 55.6%) |
| Random forest, equal | 100.0% (100.0% to 100.0%) | 86.1% (72.2% to 97.2%) |
| Baseline, strict | 66.7% (66.7% to 66.7%) | 16.7% (8.3% to 25.0%) |
| Isolation Forest, strict | 33.3% (25.0% to 41.7%) | 0.0% (0.0% to 0.0%) |
| Random forest, strict | 80.6% (72.2% to 88.9%) | 61.1% (47.2% to 75.0%) |

An interval with no width only means that every session agreed. It is not
certainty: 36 caught out of 36 still allows a true rate as low as 90% (95%
Wilson interval).

## Windows: precision, recall and false alarms

Precision is the share of flagged windows that are attacks. Recall is the share
of attack windows that are flagged. The last column counts false alarms per
hour in the sessions with normal use only, 3.0 hours in all.

| Detector | Precision | Recall | Normal windows flagged | False alarms per hour |
| --- | --- | --- | --- | --- |
| Rules | 76.1% (67.9% to 84.2%) | 33.2% (27.8% to 37.6%) | 3.5% (2.2% to 4.7%) | 2.7 |
| Baseline, equal | 76.6% (66.2% to 84.6%) | 38.9% (29.9% to 45.7%) | 3.9% (2.6% to 5.4%) | 3.3 |
| Isolation Forest, equal | 56.6% (44.4% to 66.7%) | 40.8% (31.0% to 48.7%) | 10.4% (7.9% to 12.9%) | 9.7 |
| Random forest, equal | 68.0% (60.3% to 75.4%) | 72.5% (61.9% to 81.9%) | 11.3% (8.5% to 13.9%) | 13.0 |
| Baseline, strict | 100.0% (100.0% to 100.0%) | 24.2% (18.7% to 29.0%) | 0.0% (0.0% to 0.0%) | 0.0 |
| Isolation Forest, strict | 80.0% (64.7% to 100.0%) | 5.7% (4.3% to 7.3%) | 0.5% (0.0% to 1.0%) | 1.0 |
| Random forest, strict | 92.0% (85.9% to 97.2%) | 49.3% (40.6% to 56.8%) | 1.4% (0.5% to 2.4%) | 2.0 |

With 637 normal windows, this test cannot show a false alarm rate below about
0.47%, even for a detector that raised none.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="precision-recall-dark.svg">
  <img src="precision-recall.svg" alt="Precision and recall of each model at every threshold, and of the rules">
</picture>

Each line is one model at every threshold, and the dot is the rules. Further up
and to the right is better.

Average precision sums up each curve. Guessing would give 0.25.

| Detector | Average precision |
| --- | --- |
| Baseline | 0.57 (0.48 to 0.65) |
| Isolation Forest | 0.50 (0.42 to 0.57) |
| Random forest | 0.81 (0.73 to 0.87) |

## The same number of false alarms

Here each model's threshold is moved until it raises as many false alarms on
this test as the rules did. This uses the answers, so it is a comparison and
not something anyone could do in advance.

| Detector | False alarms | Loud attacks caught | Quiet attacks caught |
| --- | --- | --- | --- |
| Rules | 22 | 36 of 36 | 12 of 36 |
| Baseline | 18 | 30 of 36 | 12 of 36 |
| Isolation Forest | 22 | 24 of 36 | 4 of 36 |
| Random forest | 21 | 34 of 36 | 23 of 36 |

## What set off the false alarms

| Normal activity | Windows | Rules | Baseline, equal | Isolation Forest, equal | Random forest, equal | Baseline, strict | Isolation Forest, strict | Random forest, strict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| admin-sweep | 21 |  | 4 | 20 |  |  | 3 |  |
| app-telemetry | 40 |  |  |  | 7 |  |  |  |
| browse | 9 |  | 1 | 1 |  |  |  |  |
| cdn-names | 24 |  | 3 | 9 |  |  |  |  |
| database-retry | 69 |  |  | 9 | 21 |  |  | 2 |
| feed-reader | 77 | 2 | 5 | 7 | 7 |  |  |  |
| health-check | 61 | 20 |  |  | 8 |  |  | 4 |
| mistyped-login | 15 |  |  |  |  |  |  |  |
| name lookup | 178 |  |  |  |  |  |  |  |
| odd-search | 25 |  | 12 | 15 | 2 |  |  |  |
| polite-crawler | 22 |  |  | 1 | 1 |  |  |  |
| ssh-job | 69 |  |  |  | 26 |  |  | 3 |
| ssh-login | 27 |  |  | 4 |  |  |  |  |

## An attack type the model has never seen

"Never seen" is a random forest that was trained without any example of the
attack in that line.

| Attack | Equal: known | Equal: never seen | Strict: known | Strict: never seen |
| --- | --- | --- | --- | --- |
| dns-exfil (loud) | 6 of 6 | 0 of 6 | 6 of 6 | 0 of 6 |
| dns-exfil (quiet) | 6 of 6 | 0 of 6 | 6 of 6 | 0 of 6 |
| page-discovery (loud) | 6 of 6 | 0 of 6 | 6 of 6 | 0 of 6 |
| page-discovery (quiet) | 6 of 6 | 0 of 6 | 3 of 6 | 0 of 6 |
| port-scan (loud) | 6 of 6 | 0 of 6 | 6 of 6 | 0 of 6 |
| port-scan (quiet) | 6 of 6 | 0 of 6 | 6 of 6 | 0 of 6 |
| sql-injection (loud) | 6 of 6 | 0 of 6 | 0 of 6 | 0 of 6 |
| sql-injection (quiet) | 6 of 6 | 0 of 6 | 6 of 6 | 0 of 6 |
| ssh-guess (loud) | 6 of 6 | 0 of 6 | 5 of 6 | 0 of 6 |
| ssh-guess (quiet) | 3 of 6 | 0 of 6 | 1 of 6 | 0 of 6 |
| web-beacon (loud) | 6 of 6 | 0 of 6 | 6 of 6 | 0 of 6 |
| web-beacon (quiet) | 4 of 6 | 0 of 6 | 0 of 6 | 0 of 6 |

## Time to the first alert

The middle value over the attacks that were caught. A rule alerts during the
window. A model has to wait until the minute is over.

| Detector | Loud attacks | Quiet attacks |
| --- | --- | --- |
| Rules | 3 s, from 36 | 115 s, from 12 |
| Baseline, equal | 26 s, from 30 | 75 s, from 12 |
| Isolation Forest, equal | 26 s, from 30 | 37 s, from 14 |
| Random forest, equal | 35 s, from 36 | 60 s, from 31 |
| Baseline, strict | 29 s, from 24 | 182 s, from 6 |
| Isolation Forest, strict | 26 s, from 12 | none caught |
| Random forest, strict | 37 s, from 29 | 73 s, from 22 |

## If attacks were rare

In this lab, 25% of the windows are attacks. Suppose it were 1 in 10,000, with
the same recall and the same share of normal windows flagged. Then most alerts
would be false:

| Detector | Recall | Normal windows flagged | Alerts that are real | In other words |
| --- | --- | --- | --- | --- |
| Rules | 33.2% | 3.45% | 0.10% | 1 in 1,042 |
| Baseline, equal | 38.9% | 3.92% | 0.10% | 1 in 1,011 |
| Isolation Forest, equal | 40.8% | 10.36% | 0.04% | 1 in 2,543 |
| Random forest, equal | 72.5% | 11.30% | 0.06% | 1 in 1,560 |
| Baseline, strict | 24.2% | 0.47% (no false alarm seen, so this uses the highest rate the test cannot rule out) | 0.51% | 1 in 196 |
| Isolation Forest, strict | 5.7% | 0.47% | 0.12% | 1 in 829 |
| Random forest, strict | 49.3% | 1.41% | 0.35% | 1 in 288 |
