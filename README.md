# network-detection-lab

**On the same traffic, how do detection rules I can read compare with a machine
learning detector, at the same false alarm budget, and where does each one
fail?**

The rules caught all 36 loud attacks and 12 of 36 quiet ones, and a random
forest set to about the same number of false alarms caught 34 and 23. At the
limit chosen before the test, the forest caught 36 and 31, but it raised 72
false alarms against 22 for the rules. It caught none of the 72 attacks when
their type was left out of its training, so it found variations of what it knew
and nothing new.

![A run of make demo: a port scan is caught by Suricata and Zeek](docs/demo.gif)

*A real run of `make demo`, with the waiting times cut short.*

## How it fits together

```mermaid
flowchart LR
  subgraph sealed["Sealed Docker network, no route out"]
    clients["Clients: normal users and attacks,<br/>same image, random addresses"]
    subgraph shared["One shared network namespace"]
      servers["Shop, SSH, DNS and collector"]
      capture["Capture"]
    end
    clients --> servers
    servers -.-> capture
  end
  capture --> pcap["Saved packets"]
  pcap --> suricata["Suricata"]
  pcap --> zeek["Zeek"]
  suricata --> rules["Alerts from rules"]
  zeek --> rules
  zeek --> features["Features per pair of computers per minute"]
  features --> models["Baseline, Isolation Forest, random forest"]
  rules --> score["Same scoring for all"]
  models --> score
  labels["Answer key"] --> score
```

The sensors work inside the servers' network namespace, because a container on
a Docker network does not see traffic between other containers. The answer key
only meets the alerts at the scoring step, so no detector can read it.

## Run it

You need Linux with Docker, Compose, `make` and Python 3.12 or newer. The
[setup guide](docs/setup.md) covers a new Ubuntu machine and Windows.

```
make demo        # one short session with a port scan, watched live by both sensors
```

| Command | What it does |
|---|---|
| `make test` | Runs every test, including the safety refusals |
| `make evaluate` | Rebuilds every result table, chart and the web report from saved data |
| `make reproduce` | Repeats the whole experiment in a copy, in about 3 hours |
| `make clean` | Removes everything the lab created, including recorded sessions |

**Safety:** the shop and the SSH account are deliberately weak, and the attacks
are real techniques. Run them only through these commands. Attacks refuse to
start unless the network is sealed. Read the [safety notice](docs/safety.md).

## Results

24 test sessions, 72 attacks, 637 normal windows. A window is one pair of
computers in one minute.

| Detector | Loud attacks caught | Quiet attacks caught | False alarms | Per hour of normal use |
|---|---|---|---|---|
| Rules | 36 of 36 | 12 of 36 | 22 | 2.7 |
| Simple baseline | 30 of 36 | 12 of 36 | 25 | 3.3 |
| Isolation Forest, learns from normal traffic only | 30 of 36 | 14 of 36 | 66 | 9.7 |
| Random forest, learns from labelled attacks | 36 of 36 | 31 of 36 | 72 | 13.0 |
| Random forest, moved to the rules' number of false alarms | 34 of 36 | 23 of 36 | 21 | |

This is a small sample. For quiet attacks, the 95% interval is 17% to 47% for
the rules and 72% to 97% for the random forest at its own limit.

- [All results](docs/results/README.md), with intervals, precision and recall,
  time to the first alert, and what happens when attacks are rare
- The [web report](docs/index.html): download it and open it in a browser
- [ATT&CK coverage](docs/attack-coverage.md), including what is not covered
- An [incident report](docs/incident-report.md) written from one test session

## How it was measured

1. The rules and models were tuned on 20 development sessions only, with whole
   sessions kept together.
2. The rules, models and limits were then frozen and pushed, before any test
   session was recorded.
3. The 24 test sessions used new seeds: 12 with all six attacks, half loud and
   half quiet, and 12 with normal use only.
4. Every detector read the same packets and went through the same scoring.
5. An attack counts as caught when at least one of its windows is flagged for
   the right pair of computers.

Normal use includes activity that looks suspicious on purpose, such as health
checks on a timer, mistyped passwords and searches for "union" and "select".

More detail: [the rules](docs/detections/README.md),
[the models](docs/ml/README.md), [the session data](data/README.md),
[ten pitfalls and how they were handled](docs/pitfalls.md) and
[the papers behind it](docs/reading.md).

