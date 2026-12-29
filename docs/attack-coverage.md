# ATT&CK coverage

MITRE ATT&CK Enterprise v20.2. "Caught" counts the test sessions, and comes from
the [results](results/README.md).

## Covered

| Technique | Tactic | Rule | Caught, loud | Caught, quiet |
|---|---|---|---|---|
| T1046 Network Service Discovery | Discovery | [Fast](detections/fast-port-scan.md) and [slow](detections/slow-port-scan.md) port scan | 6 of 6 | 6 of 6 |
| T1110.001 Password Guessing | Credential Access | [SSH password guessing](detections/ssh-password-guessing.md) | 6 of 6 | 0 of 6 |
| T1190 Exploit Public-Facing Application | Initial Access | [SQL injection](detections/sql-injection.md) | 6 of 6 | 6 of 6 |
| T1595.003 Wordlist Scanning | Reconnaissance | [Hidden page discovery](detections/hidden-page-discovery.md) | 6 of 6 | 0 of 6 |
| T1071.001 Web Protocols | Command and Control | [Web beaconing](detections/web-beacon.md) | 6 of 6 | 0 of 6 |
| T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol, related: T1071.004 DNS | Exfiltration | [Data hidden in DNS names](detections/dns-volume.md) | 6 of 6 | 0 of 6 |

Covering a technique here means one way of doing it. T1190 holds every kind of
attack on a public application, and the lab tries only SQL injection in one
search box.

## Not covered

These could be seen on a network, but nothing in the lab tests or detects them.

| Technique | Why it matters here |
|---|---|
| T1110.003 Password Spraying | One password against many users is not simulated. The rule only counts connections, so a slow attempt would be missed. |
| T1110.004 Credential Stuffing | The shop's login page has no rule at all. |
| T1573 Encrypted Channel | All web traffic in the lab is unencrypted. With HTTPS, the SQL injection and hidden page rules would see nothing. |
| T1041 Exfiltration Over C2 Channel | Nothing measures how much data leaves over the web. |
| T1572 Protocol Tunneling | Only small amounts hidden in DNS names are tried. |
| T1571 Non-Standard Port | The beacon script only looks at web traffic that Zeek recognises. |
| T1021.004 SSH | There is one server, so nobody can move from one to the next. |
| T1557 Adversary-in-the-Middle | The sensors see one point and do not check who owns an address. |
| T1498 Network Denial of Service | It is not simulated. |

Everything that happens inside a computer is also out of reach, such as T1059
Command and Scripting Interpreter. The lab has network sensors only.
