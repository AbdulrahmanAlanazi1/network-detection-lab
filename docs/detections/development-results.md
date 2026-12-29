# Results on the development sessions

Written by `python3 -m detect.tune --write` from 20 development sessions. These
sessions were used to choose the thresholds, so the numbers here are not a fair
test. The fair test uses new sessions.

## The highest value each kind of episode reached

| Episode | Kind | connections in 10 s | failed ports in 10 min | SSH sessions in 60 s | 404 answers in 60 s | DNS characters in 5 min |
|---|---|---|---|---|---|---|
| **Threshold** |  | **50** | **10** | **10** | **15** | **500** |
| dns-exfil (loud) | attack | 0 | 0 | 0 | 0 | 1200 |
| dns-exfil (quiet) | attack | 0 | 0 | 0 | 0 | 48 |
| page-discovery (loud) | attack | 27 | 0 | 0 | 26 | 0 |
| page-discovery (quiet) | attack | 1 | 0 | 0 | 3 | 0 |
| port-scan (loud) | attack | 300 | 300 | 0 | 0 | 0 |
| port-scan (quiet) | attack | 1 | 15 | 0 | 0 | 0 |
| sql-injection (loud) | attack | 4 | 0 | 0 | 0 | 0 |
| sql-injection (quiet) | attack | 1 | 0 | 0 | 0 | 0 |
| ssh-guess (loud) | attack | 18 | 0 | 18 | 0 | 0 |
| ssh-guess (quiet) | attack | 1 | 0 | 2 | 0 | 0 |
| web-beacon (loud) | attack | 1 | 0 | 0 | 0 | 0 |
| web-beacon (quiet) | attack | 1 | 0 | 0 | 0 | 0 |
| admin-sweep | normal | 6 | 4 | 0 | 0 | 0 |
| app-telemetry | normal | 2 | 0 | 0 | 0 | 0 |
| browse | normal | 8 | 0 | 0 | 0 | 0 |
| cdn-names | normal | 0 | 0 | 0 | 0 | 311 |
| database-retry | normal | 1 | 2 | 0 | 0 | 0 |
| feed-reader | normal | 1 | 0 | 0 | 3 | 0 |
| health-check | normal | 1 | 0 | 0 | 0 | 0 |
| mistyped-login | normal | 4 | 0 | 0 | 0 | 0 |
| odd-search | normal | 5 | 0 | 0 | 0 | 0 |
| polite-crawler | normal | 3 | 0 | 0 | 2 | 0 |
| ssh-job | normal | 1 | 0 | 3 | 0 | 0 |
| ssh-login | normal | 3 | 0 | 4 | 0 | 0 |

## How many episodes made each rule alert

| Episode | Kind | Run | Fast port scan | Slow port scan | SSH guessing | SQL injection | Page discovery | Beacon | DNS volume |
|---|---|---|---|---|---|---|---|---|---|
| dns-exfil (loud) | attack | 5 |  |  |  |  |  |  | 5 |
| dns-exfil (quiet) | attack | 4 |  |  |  |  |  |  |  |
| page-discovery (loud) | attack | 2 |  |  |  |  | 2 |  |  |
| page-discovery (quiet) | attack | 4 |  |  |  |  |  |  |  |
| port-scan (loud) | attack | 7 | 7 | 7 |  |  |  |  |  |
| port-scan (quiet) | attack | 5 |  | 5 |  |  |  |  |  |
| sql-injection (loud) | attack | 2 |  |  |  | 2 |  |  |  |
| sql-injection (quiet) | attack | 6 |  |  |  | 6 |  |  |  |
| ssh-guess (loud) | attack | 4 |  |  | 4 |  |  |  |  |
| ssh-guess (quiet) | attack | 5 |  |  |  |  |  |  |  |
| web-beacon (loud) | attack | 4 |  |  |  |  |  | 4 |  |
| web-beacon (quiet) | attack | 3 |  |  |  |  |  |  |  |
| admin-sweep | normal | 9 |  |  |  |  |  |  |  |
| app-telemetry | normal | 12 |  |  |  |  |  |  |  |
| browse | normal | 17 |  |  |  |  |  | 1 |  |
| cdn-names | normal | 14 |  |  |  |  |  |  |  |
| database-retry | normal | 11 |  |  |  |  |  |  |  |
| feed-reader | normal | 10 |  |  |  |  |  | 1 |  |
| health-check | normal | 22 |  |  |  |  |  | 22 |  |
| mistyped-login | normal | 12 |  |  |  |  |  |  |  |
| odd-search | normal | 13 |  |  |  |  |  |  |  |
| polite-crawler | normal | 13 |  |  |  |  |  |  |  |
| ssh-job | normal | 17 |  |  |  |  |  |  |  |
| ssh-login | normal | 16 |  |  |  |  |  |  |  |

Alerts that belong to no episode: 0.
