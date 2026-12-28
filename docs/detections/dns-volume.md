# Data hidden in DNS names

| | |
|---|---|
| Script | Zeek `LabDNS::High_Volume`, in `rules/zeek/dns-volume.zeek` |
| Technique | T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol, with T1071.004 DNS as a related technique (ATT&CK v20.2) |

## What it looks for

One computer looks up different names under one domain, and together they are at
least 500 characters long, within five minutes. The domain itself is not
counted, only the part in front of it.

Data can be carried inside a name, such as `secretdata.example.com`. The
attacker runs the DNS server for that domain and reads the names. Each name has
to be new, because a repeated name carries nothing and may be answered from
memory. So the length of the different names is an upper limit on how much
data has left.

## Why this threshold

Content networks also use long, random-looking names, so one long name proves
nothing. The total separates them better: a page uses some long names, while
moving a file needs a lot of them. 500 characters is only a few
sentences of text, so the script is quite sensitive to real data transfers.

## Known false alarms

- Content networks and advertising services that use a new name for each visitor
- Security products that look up file fingerprints through DNS
- Two unrelated sites under an ending like `co.uk`, because the script takes
  the last two parts of a name as the domain

## How an attacker could avoid it

- Send slowly. The quiet version in this lab sends very little, and the script
  misses it.
- Spread the names over several domains
- Use encrypted DNS, which hides the names
