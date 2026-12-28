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
| cdn-names | normal | 0 | 0 | 0 | 0 | 304 |
| health-check | normal | 1 | 0 | 0 | 0 | 0 |
| mistyped-login | normal | 4 | 0 | 0 | 0 | 0 |
| odd-search | normal | 6 | 0 | 0 | 0 | 0 |
| polite-crawler | normal | 4 | 0 | 0 | 2 | 0 |
| ssh-login | normal | 3 | 0 | 5 | 0 | 0 |

## How many episodes made each rule alert

| Episode | Kind | Run | Fast port scan | Slow port scan | SSH guessing | SQL injection | Page discovery | Beacon | DNS volume |
|---|---|---|---|---|---|---|---|---|---|
| dns-exfil (loud) | attack | 6 |  |  |  |  |  |  | 6 |
| dns-exfil (quiet) | attack | 3 |  |  |  |  |  |  |  |
| page-discovery (loud) | attack | 4 |  |  |  |  | 4 |  |  |
| page-discovery (quiet) | attack | 5 |  |  |  |  |  |  |  |
| port-scan (loud) | attack | 5 | 5 | 5 |  |  |  |  |  |
| port-scan (quiet) | attack | 4 |  | 4 |  |  |  |  |  |
| sql-injection (loud) | attack | 3 |  |  |  |  |  |  |  |
| sql-injection (quiet) | attack | 5 |  |  |  |  |  |  |  |
| ssh-guess (loud) | attack | 7 |  |  | 7 |  |  |  |  |
| ssh-guess (quiet) | attack | 2 |  |  |  |  |  |  |  |
| web-beacon (loud) | attack | 7 |  |  |  |  |  |  |  |
| web-beacon (quiet) | attack | 3 |  |  |  |  |  |  |  |
| admin-sweep | normal | 17 |  |  |  |  |  |  |  |
| app-telemetry | normal | 16 |  |  |  |  |  |  |  |
| browse | normal | 21 |  |  |  |  |  |  |  |
| cdn-names | normal | 20 |  |  |  |  |  |  |  |
| health-check | normal | 13 |  |  |  |  |  |  |  |
| mistyped-login | normal | 14 |  |  |  |  |  |  |  |
| odd-search | normal | 27 |  |  |  |  |  |  |  |
| polite-crawler | normal | 17 |  |  |  |  |  |  |  |
| ssh-login | normal | 21 |  |  |  |  |  |  |  |

Not written yet, so always empty: SQL injection, Beacon.

Alerts that belong to no episode: 0.
