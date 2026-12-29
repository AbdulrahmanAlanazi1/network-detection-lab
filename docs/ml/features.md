# What the learning detectors look at

Each row describes one pair of computers during one minute. Features ending in
`_5m` look at the five minutes up to the end of that minute, so that slow
behaviour is visible too. `ml/features.py` works them out from Zeek's logs.

| Feature | Why it describes behaviour |
|---|---|
| `connections`, `connections_5m` | How busy the pair is. Tools are faster than people. |
| `different_ports`, `different_ports_5m` | How many services are tried. Normal use needs a few, a scan tries many. This counts ports and never says which ones. |
| `refused_share`, `refused_ports_5m` | How often nothing answers. A scan guesses, so most of its guesses are wrong. |
| `web_requests` | How many pages are asked for. |
| `missing_page_share`, `missing_pages_5m` | How often a page does not exist. Someone who guesses page names is mostly wrong. |
| `different_page_share` | Whether each request is for something new, or the same page again and again as a timer does. |
| `longest_search` | The length of the longest search text. An injected command is longer than a product name. |
| `symbol_share` | The share of characters in the search that are not letters, digits or spaces. Commands need quotes, commas and dashes. |
| `ssh_sessions`, `ssh_sessions_5m` | How often a login is attempted. The password is encrypted. Zeek does estimate whether a login worked, but this was overlooked and is not used (see [failures](../failures.md)). |
| `dns_queries` | How many names are looked up. |
| `dns_name_length` | How long the part in front of the domain is. Data hidden in names makes them long. |
| `dns_characters_5m` | How many characters of different names were sent, which limits how much data they can carry. |
| `average_gap_5m` | How long the pair waits between contacts. |
| `gap_unevenness_5m` | How regular the waiting is. A timer has 0, and people are uneven. |

## What is never a feature

- **Addresses, names and port numbers.** They say who and where, not what
  happened. A model could learn which machine attacked.
- **Clock time, window number and session id.** An attack does not look different
  at another time of day.
- **Message sizes.** Every simulated beacon posts the same number of bytes, so
  its size would give it away without saying anything about real beacons.

## Features that are almost perfect

A feature that separates an attack perfectly can be a real sign of it, or a
mistake in how the lab was built. `ml/train.py` tests every feature on its own,
and [development-results.md](development-results.md) lists those that reach 0.95.

**The first check found mistakes in the lab.** Only attackers used quotes or
long text in searches. Only attackers looked up short random names, logged in
slowly over SSH or were refused slowly. Beacons always posted 26 bytes and
normal programs always 7. A model would have looked good for the wrong reasons.
Normal users now do these things too, and all sessions were recorded again.
The random forest's average precision on the development sessions went from 0.92
to 0.82. Not all of that is due to the harder traffic, because the new sessions
also contain a different mix of attacks. The older recordings are not kept here.

**What is left after that:**

| Features | Attack | Real sign, or the lab? |
|---|---|---|
| Counts and `average_gap_5m` | every loud attack | Real. Loud attacks are fast on purpose. No normal activity in the lab is that busy, but on a real network a backup or a busy proxy would be. |
| `different_ports_5m`, `refused_ports_5m` | quiet port scan | Real. Trying many ports is what a scan is, however slow. |
| `missing_page_share`, `missing_pages_5m` | quiet page discovery | Partly the lab. Guessing names does cause missing pages, but few normal users in the lab meet as many. |
| `longest_search`, `symbol_share` | SQL injection | Partly the lab. Injected commands are long and full of symbols, but the lab only uses four of them. |
| `dns_name_length`, `dns_characters_5m` | quiet data in DNS | Mostly the lab. The simulator always hides exactly 8 characters in a name, so a model can learn that number. Real tools vary. |

So the results for the last three rows are probably better than they would be on
a real network.
