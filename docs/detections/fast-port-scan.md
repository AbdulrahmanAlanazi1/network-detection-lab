# Fast port scan

| | |
|---|---|
| Rule | Suricata `1000001`, in `rules/suricata/scan.rules` |
| Technique | T1046 Network Service Discovery (ATT&CK v20.2) |

## What it looks for

One computer sends at least 50 connection requests to another within 10
seconds. A connection request is a TCP packet with only the SYN flag set.

## Why this threshold

A person or a program using a few services opens a handful of connections in 10
seconds. A scanner that tries hundreds of ports opens hundreds. 50 sits between
the two. `development-results.md` shows how high each kind of episode went.

## Known false alarms

- A web page that loads many small files, each over its own connection
- A load test or a busy program that does not reuse connections
- A company's own vulnerability scanner

The rule counts requests, not different ports, so any burst of connections to
one port also sets it off.

## How an attacker could avoid it

- Scan slowly. The slow port scan script covers part of this gap.
- Spread the scan over several computers, because each pair is counted alone.
- Try only the few ports that matter.
