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
| `ssh_sessions`, `ssh_sessions_5m` | How often a login is attempted. Zeek cannot see whether the password was right, because SSH is encrypted. |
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
