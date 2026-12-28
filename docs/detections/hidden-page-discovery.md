# Hidden page discovery

| | |
|---|---|
| Rule | Suricata `1000004`, in `rules/suricata/web-discovery.rules` |
| Technique | T1595.003 Wordlist Scanning (ATT&CK v20.2) |

## What it looks for

A web server answers "404 not found" to one computer at least 15 times within
60 seconds. The rule reads the server's answers, so in the alert the source is
the web server and the destination is the computer that is guessing.

## Why this threshold

Following links on a working site rarely leads to a missing page. A
well-behaved crawler meets a few. Someone working through a word list gets
almost nothing else.

## Known false alarms

- A site that has just moved its pages, so old links and bookmarks fail
- A page with many broken pictures
- A crawler working from an old list of pages

## How an attacker could avoid it

- Guess slowly, or use a short list. The quiet version in this lab does both,
  and the rule misses it.
- Use HTTPS, because the rule can only read unencrypted traffic
- Attack a site that answers "200 OK" for missing pages
