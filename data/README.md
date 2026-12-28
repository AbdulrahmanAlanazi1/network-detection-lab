# Session data

Each session is one recorded run of the lab: real traffic captured to a pcap,
with an answer key that says exactly which attacks ran and when.

## What a session folder holds

- `session.pcap` — every packet that reached the servers during the session
- `labels.jsonl` — one line per episode: id, kind (attack or normal), attack
  type, ATT&CK technique, loud or quiet, source, destination, ports, and the
  start and end times (both as seconds into the session and as wall-clock time)
- `manifest.json` — the seed, the sensor image digests, the git commit, and the
  pcap's SHA-256 and size
- `plan.json` — the plan the session was built from, before it ran

The labels are the answer key. They live only here, in the session folder, which
no detector container ever mounts, so no detector can read the answers.

## Why the pcaps are not in git

The pcaps are large and are regenerated from the seeds, so git holds only the
seeds and hashes (`samples/dev-sessions.md`) and one small worked example
(`samples/example-session/`). Create the full development set with:

    make sessions        # 12 sessions, 15 minutes each, into data/dev/
    make verify          # confirm every labelled episode is in its pcap

## A note on session length

The committed default is 15 minutes (900 seconds), which is what `make sessions`
uses on a normal machine. The sessions first generated for this project, and the
hashes in `samples/dev-sessions.md`, used a shorter 480-second length, because
the project's cloud machine caps a single command at 10 minutes and a 15-minute
session cannot finish inside that. A session's length only changes how much
traffic it holds, not how it is built, so the same seeds give the same plan at
either length. Regenerating at 15 minutes will produce different pcap hashes.
