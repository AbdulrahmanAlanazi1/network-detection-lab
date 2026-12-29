# Web beaconing

| | |
|---|---|
| Script | Zeek `LabBeacon::Regular_Requests`, in `rules/zeek/beacon.zeek` |
| Technique | T1071.001 Web Protocols (ATT&CK v20.2) |

## What it looks for

One computer sends web requests to another at even intervals. Malware often
checks in with its server on a timer, while people leave uneven gaps.

For each pair of computers, the script remembers the requests of the last ten
minutes and measures the gaps between them. It works out the average gap, and
then how far the gaps are from it on average. Dividing the second number by the
first gives the unevenness. A perfect timer has 0.

## Why these limits

- **At least 6 gaps:** two or three even gaps happen by chance.
- **An average of at least 1 second:** a page that loads many pictures at once
  also has even gaps, close to zero.
- **An unevenness of at most 0.1:** a simple timer varies by much less than a
  tenth. Dividing by the average makes the limit fair for short and long timers.

## Known false alarms

- Anything else that runs on a timer: health checks, update checks, a page that
  refreshes itself. In the development sessions every health check set it off.
- A visitor or a program whose requests happen to be evenly spaced

`development-results.md` has the counts. Timing alone cannot tell a beacon from
a health check. On a real network, an analyst would keep a list of known health
checks and leave them out.

## How an attacker could avoid it

- Add a random delay to each check-in. The quiet version in this lab does this,
  and the script misses it.
- Leave more than 100 seconds between check-ins, so that fewer than 6 gaps fit
  into ten minutes
- Send other web requests to the same server in between
