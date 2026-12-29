# SQL injection

| | |
|---|---|
| Rule | Suricata `1000003`, in `rules/suricata/web-sqli.rules` |
| Technique | T1190 Exploit Public-Facing Application (ATT&CK v20.2) |

## What it looks for

A web address that contains, in this order:

1. a single quote, which ends the search text early
2. the word `union`
3. the word `select`, with only spaces or SQL comments in between

`UNION SELECT` adds rows from another table to an answer. In the shop, it
reads the user table through the search page.

The rule decodes the address first, so `%27` and `'` are the same to it. It
ignores upper and lower case. It accepts a comment, `/**/`, where a space could
go, because SQL does too.

## Why there is no threshold

One request is enough to steal data, so the rule alerts on the first one. What
keeps it quiet is asking for all three parts. A search for "union jack mug" or
"select roast" has only one of them.

## Known false alarms

- A search that quotes real SQL, such as one on a site that teaches databases
- Text with an apostrophe that later says "union select"

## How an attacker could avoid it

- Use an injection without `UNION SELECT`. The attack in this lab also sends
  `' OR '1'='1`, and the rule does not alert on that request.
- Inject into a place that takes a number, where no quote is needed
- Write `UNION ALL SELECT`
- Send it in a form instead of the address, because the rule reads only the
  address
- Use HTTPS, because the rule can only read unencrypted traffic

The real fix is in the shop's code: pass the search text as a parameter, as the
login page does.
