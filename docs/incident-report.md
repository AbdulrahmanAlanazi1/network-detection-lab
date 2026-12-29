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
