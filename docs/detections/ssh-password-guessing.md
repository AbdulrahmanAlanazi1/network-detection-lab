# SSH password guessing

| | |
|---|---|
| Rule | Suricata `1000002`, in `rules/suricata/ssh.rules` |
| Technique | T1110.001 Password Guessing (ATT&CK v20.2) |

## What it looks for

One computer starts at least 10 SSH sessions with another within 60 seconds.

SSH is encrypted, so the network does not show whether a password was wrong.
Zeek tries to work it out from packet sizes, but in this lab its `ssh.log` had
no result for failed logins. Counting sessions is simpler and does not depend
on a guess.

## Why this threshold

A person who mistypes a password needs a few seconds for each attempt and stops
after a few. Ten sessions in a minute means one every six seconds without a
pause.

## Known false alarms

- Scripts and tools that open a new SSH session for every command, such as
  some backup and server management tools
- Copying many files, one connection for each

## How an attacker could avoid it

- Guess slowly. The quiet version in this lab does this, and the rule misses
  it. Lowering the threshold far enough would also flag people who mistype.
- Try several passwords inside one session, because the rule counts sessions
- Guess from many computers

The server's own login log shows every failed password. On a real network that
is a better place to catch slow guessing.
