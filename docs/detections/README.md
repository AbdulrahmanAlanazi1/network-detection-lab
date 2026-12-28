# Detections

Each page says what a detection looks for, why its threshold has that value,
what sets it off by mistake and how an attacker could avoid it.

| Detection | Tool | Technique (ATT&CK v20.2) |
|---|---|---|
| [Fast port scan](fast-port-scan.md) | Suricata | T1046 |
| [Slow port scan](slow-port-scan.md) | Zeek | T1046 |
| [SSH password guessing](ssh-password-guessing.md) | Suricata | T1110.001 |
| [Hidden page discovery](hidden-page-discovery.md) | Suricata | T1595.003 |
| [Data hidden in DNS names](dns-volume.md) | Zeek | T1048.003, related: T1071.004 |

The SQL injection rule (T1190) and the beacon script (T1071.001) are not
written yet. Their pages follow with them.

[Results on the development sessions](development-results.md) shows how high
normal use and attacks reached for each threshold.

## Two techniques that look alike

T1046 describes looking for services from inside a network. T1595.003 describes
an attacker preparing from outside. This lab has one small network, so its page
discovery really comes from inside. T1595.003 is still used, because it is the
technique that describes working through a word list.
