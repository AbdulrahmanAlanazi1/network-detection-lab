# Learning detectors on the development sessions

Written by `python3 -m ml.train --freeze` from `data/tables/dev.csv`: 20 sessions,
149 attack windows and 562 normal windows. Every score is for a session the detector
did not learn from. The settings and thresholds were chosen on these same
sessions, so the numbers are a little too kind. The fair test uses new sessions.

## Settings

Average precision sums up the balance between missed attacks and false alarms.
A perfect detector has 1. Guessing would give 0.21, the share of attack windows.

| Detector | Settings chosen | Average precision |
| --- | --- | --- |
| Baseline | none to choose | 0.58 |
| Isolation Forest | max_samples = 256, max_features = 1.0 | 0.53 |
| Random forest | min_samples_leaf = 3, max_features = sqrt | 0.82 |

## Attacks caught

There are two false alarm budgets. *Equal* allows a detector to flag as many
normal windows as the rules did, 7.3%. *Strict* allows 1.0%. An attack counts
as caught when at least one of its windows is flagged.

| Attack | Rules | Baseline, equal budget | Baseline, strict budget | Isolation Forest, equal budget | Isolation Forest, strict budget | Random forest, equal budget | Random forest, strict budget |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Normal windows flagged** | 41 | 26 | 2 | 41 | 5 | 41 | 5 |
| dns-exfil (loud) | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 |
| dns-exfil (quiet) | 0 of 4 | 0 of 4 | 0 of 4 | 0 of 4 | 0 of 4 | 3 of 4 | 3 of 4 |
| page-discovery (loud) | 2 of 2 | 2 of 2 | 2 of 2 | 2 of 2 | 1 of 2 | 2 of 2 | 0 of 2 |
| page-discovery (quiet) | 0 of 4 | 0 of 4 | 0 of 4 | 2 of 4 | 0 of 4 | 3 of 4 | 0 of 4 |
| port-scan (loud) | 7 of 7 | 7 of 7 | 7 of 7 | 7 of 7 | 7 of 7 | 7 of 7 | 7 of 7 |
| port-scan (quiet) | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 | 0 of 5 | 5 of 5 | 5 of 5 |
| sql-injection (loud) | 2 of 2 | 1 of 2 | 0 of 2 | 2 of 2 | 0 of 2 | 2 of 2 | 0 of 2 |
| sql-injection (quiet) | 6 of 6 | 1 of 6 | 0 of 6 | 6 of 6 | 0 of 6 | 6 of 6 | 6 of 6 |
| ssh-guess (loud) | 4 of 4 | 4 of 4 | 4 of 4 | 4 of 4 | 0 of 4 | 4 of 4 | 4 of 4 |
| ssh-guess (quiet) | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 3 of 5 | 1 of 5 |
| web-beacon (loud) | 4 of 4 | 0 of 4 | 0 of 4 | 0 of 4 | 0 of 4 | 3 of 4 | 2 of 4 |
| web-beacon (quiet) | 0 of 3 | 0 of 3 | 0 of 3 | 0 of 3 | 0 of 3 | 3 of 3 | 0 of 3 |

## An attack type it has never seen

For each line, the random forest was trained again without any example of that
attack type. "Known" is the normal random forest from the table above.

| Attack | Equal: known | Equal: never seen | Strict: known | Strict: never seen |
| --- | --- | --- | --- | --- |
| dns-exfil (loud) | 5 of 5 | 0 of 5 | 5 of 5 | 0 of 5 |
| dns-exfil (quiet) | 3 of 4 | 0 of 4 | 3 of 4 | 0 of 4 |
| page-discovery (loud) | 2 of 2 | 0 of 2 | 0 of 2 | 0 of 2 |
| page-discovery (quiet) | 3 of 4 | 0 of 4 | 0 of 4 | 0 of 4 |
| port-scan (loud) | 7 of 7 | 0 of 7 | 7 of 7 | 0 of 7 |
| port-scan (quiet) | 5 of 5 | 0 of 5 | 5 of 5 | 0 of 5 |
| sql-injection (loud) | 2 of 2 | 0 of 2 | 0 of 2 | 0 of 2 |
| sql-injection (quiet) | 6 of 6 | 0 of 6 | 6 of 6 | 0 of 6 |
| ssh-guess (loud) | 4 of 4 | 0 of 4 | 4 of 4 | 0 of 4 |
| ssh-guess (quiet) | 3 of 5 | 0 of 5 | 1 of 5 | 0 of 5 |
| web-beacon (loud) | 3 of 4 | 0 of 4 | 2 of 4 | 0 of 4 |
| web-beacon (quiet) | 3 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |

## What a single feature can do

0.5 is a coin toss and 1.00 separates that attack from normal use perfectly.
`features.md` discusses every feature that reaches 0.95.

| Attack | Best single feature | All features of 0.95 or more |
| --- | --- | --- |
| dns-exfil (loud) | `connections` (1.00) | `connections`, `dns_queries`, `connections_5m`, `dns_characters_5m`, `average_gap_5m`, `gap_unevenness_5m`, `dns_name_length` |
| dns-exfil (quiet) | `dns_name_length` (1.00) | `dns_name_length`, `dns_characters_5m` |
| page-discovery (loud) | `connections` (1.00) | `connections`, `web_requests`, `missing_page_share`, `connections_5m`, `missing_pages_5m`, `average_gap_5m` |
| page-discovery (quiet) | `missing_page_share` (0.97) | `missing_page_share`, `missing_pages_5m` |
| port-scan (loud) | `connections` (1.00) | `connections`, `different_ports`, `connections_5m`, `different_ports_5m`, `refused_ports_5m`, `average_gap_5m`, `refused_share` |
| port-scan (quiet) | `refused_ports_5m` (0.98) | `refused_ports_5m`, `different_ports_5m` |
| sql-injection (loud) | `longest_search` (1.00) | `longest_search`, `symbol_share`, `average_gap_5m`, `web_requests`, `connections` |
| sql-injection (quiet) | `symbol_share` (1.00) | `symbol_share`, `longest_search` |
| ssh-guess (loud) | `connections` (1.00) | `connections`, `ssh_sessions`, `connections_5m`, `ssh_sessions_5m`, `average_gap_5m`, `gap_unevenness_5m` |
| ssh-guess (quiet) | `ssh_sessions_5m` (0.92) | none |
| web-beacon (loud) | `average_gap_5m` (0.93) | none |
| web-beacon (quiet) | `web_requests` (0.84) | none |
