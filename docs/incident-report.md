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

## Evidence

**SQL injection.** Three of the four requests set off rule 1000003. They are
shown decoded, from Zeek's `http.log`:

```
03:40:18  10.77.2.234  GET /search?q=x' UNION SELECT name, price FROM products --          200
03:40:18  10.77.2.234  GET /search?q=x' UNION SELECT sql, name FROM sqlite_master --       200
03:40:18  10.77.2.234  GET /search?q=x' OR '1'='1                                          200
03:40:18  10.77.2.234  GET /search?q=x' UNION SELECT username, password FROM users --      200
```

The second request asks the database for its list of tables, and the fourth
reads the one with passwords. The capture shows the reply to the fourth:

```
<h1>Results</h1><ul><li>alice: lab-alice-pass</li><li>bob: lab-bob-pass</li></ul>
```

So this is a confirmed theft and not only an attempt. The passwords were also
stored as plain text. (They are fake and exist only in this lab.)

**Port scan.** Suricata rule 1000001 and the Zeek slow scan script both
alerted. All 300 connections were refused, so this scan found no open port.

**Hidden pages.** Rule 1000004 alerted. The names tried include `/admin`,
`/backup`, `/.git/config` and `/.env`. Only `/login` exists, and it is a public
page.

**Possible password guessing.** The even gaps of 56 seconds suggest a script.
Zeek only estimates whether an SSH login worked, so the server's own log would
be needed to confirm that all six failed.

**Possible beacon and possible data in DNS.** The server 10.77.2.20 and the
domain `syncbox.lab` need checking with their owner. The six names carry 48
characters in total, so little could have been sent this way.

## Ruled out, or not suspicious enough

- **10.77.2.202** asked for `/health` every 15 seconds and always got a normal
  answer. That fits a monitoring program. It is the false alarm at 03:37:33.
- **10.77.2.182** has four SSH connections without a successful login, then one
  with success, within 25 seconds at uneven gaps. That fits a person mistyping
  a password. The user should be asked, because a lucky guess looks the same.
- **10.77.2.193** was refused on three database ports every 31 seconds. That
  fits a program with a wrong setting.
