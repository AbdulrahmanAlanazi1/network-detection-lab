# Incident report: customer passwords read from the shop

This is an exercise. It treats test session `test-01` as a real incident on the
lab network. The answer key was not used: every fact comes from the alerts, the
Zeek logs or the packet capture. Actions that would be taken on a real network
are written as recommendations.

| | |
|---|---|
| Date | 29 December 2026, 03:34 to 03:47 UTC |
| System | Shop web server and SSH server, 10.77.2.10 |
| Severity | High. Passwords were read. |
| First sign | 03:34:51, found later in the logs |
| First true alert | 03:40:18, SQL injection |

## Summary

At 03:40:18, a computer at 10.77.2.234 used a flaw in the shop's search page to
read the user table. The server sent back the names and passwords of two users,
alice and bob. The attack took four requests and far less than a second.

In the same 13 minutes, five other computers did things that look hostile: a
port scan, a search for hidden pages, slow password guessing, regular contact
with another server, and lookups of random names. Two of those set off
alerts. The other three were found only by reading the logs.

Nothing in the logs shows that the stolen passwords were used before the
recording ended. Whether the six computers belong to one attacker is not known.

## Timeline

All times are UTC. "Alert" means a rule raised it at the time. "Review" means it
was found afterwards in the logs.

| Time | Source | What happened | Found by |
|---|---|---|---|
| 03:34:51 to 03:37:53 | 10.77.2.228 | Eight `POST /beacon` requests of 26 bytes each to 10.77.2.20, 17 to 35 seconds apart | Review |
| 03:37:04 to 03:41:43 | 10.77.2.233 | Six SSH connections to the shop, one every 56 seconds. Zeek does not mark any login as successful. | Review |
| 03:37:33 | 10.77.2.202 | Alert for regular web requests. Judged a false alarm, see below. | Alert |
| 03:38:12 to 03:39:54 | 10.77.2.197 | Lookups of six random names under `syncbox.lab`, one every 20 seconds | Review |
| 03:40:18 | 10.77.2.234 | Four SQL injection requests. The last one returns names and passwords. | Alert |
| 03:41:04 | 10.77.2.121 | 300 connections to different ports in 6 milliseconds, all refused | Alert |
| 03:47:12 | 10.77.2.136 | 27 page names tried in 19 milliseconds. 26 do not exist, `/login` does. | Alert |
