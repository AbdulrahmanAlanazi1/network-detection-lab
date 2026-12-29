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
- A [full repeat](docs/reproduction.md) of the experiment, which gave nearly the
  same numbers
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

## Where it fails

- **The rules miss slow attacks.** They caught no quiet password guessing, page
  discovery, beacon or DNS attack.
- **The beacon rule cannot tell a beacon from a health check.** Health checks
  caused 20 of the rules' 22 false alarms.
- **The random forest only knows what it was shown.** Without port scans in its
  training, it missed even a scan of 300 ports in a moment.
- **The random forest went over its budget.** It was set to flag 7.3% of normal
  windows and flagged 11.3% in the test.
- **A useful clue was overlooked.** Zeek estimates whether an SSH login worked,
  and no detector uses it. This was found after the freeze, so it is reported
  and not fixed.

[Four misses and four false alarms](docs/failures.md) are explained with their
log lines.

## If a sensor seems blind

Packets between containers have unfinished checksums, because the sending
computer leaves that work for a network card they never reach. Suricata and
Zeek ignore such packets when they read a saved capture, which looks exactly
like a rule that does not work. Use `suricata -k none` and `zeek -C`. Live
Zeek needs `-C` too. `tests/sensors/test_checksums.py` proves the difference
for saved captures.

## Limits

- All traffic is synthetic. Scripts play the users as well as the attackers.
- There is one small network and one place to watch it from.
- The attacks and the rules come from the same project, so the rules may fit
  these attacks better than others.
- The development and test sessions come from the same generator, which makes
  the test easier than new traffic would be.
- The sample is small, and some lab habits remain that a model can learn. The
  clearest is that quiet DNS attacks always use names of eight characters.
- **These results do not predict performance on a real network.**

## What I learned

1. **A supervised model beats rules on quiet versions of attacks it knows, and
   catches nothing it does not know.** At about the same number of false alarms,
   the random forest caught 23 of 36 quiet attacks and the rules caught 12. When
   an attack type was left out of its training, it caught 0 of 72, and missed
   even a scan of 300 ports in under a second. The Isolation Forest needed no
   attack labels and caught every port scan at the equal budget, but only 4 of
   36 quiet attacks at the rules' number of false alarms.
   ([results](docs/results/README.md))
2. **Keeping to a false alarm budget on new traffic is hard.** The random
   forest's limit was set for 7.3% on the development sessions and gave 11.3% in
   the test. Its strict limit gave 1.4% in the test and 3.5% in the full repeat.
   If only 1 window in 10,000 were an attack, over 99% of the alerts would be
   false for every detector. ([repeat](docs/reproduction.md))
3. **Rules and models fail in different ways.** On loud attacks, the rules
   alerted after 3 seconds and the random forest after 35 (median). The rules
   also ignored a program that kept retrying three ports, which caused 21 of the
   forest's false alarms. But they missed all quiet password guessing, page
   discovery, beacons and DNS attacks, and could not tell a health check from a
   beacon. The forest did better on quiet attacks, but seemed to learn narrow
   timing: it caught slow password guessing with gaps like those in its training
   and missed gaps outside that range. ([failures](docs/failures.md))
4. **One missing signal can matter as much as the choice of model.** No detector
   used Zeek's estimate of whether an SSH login worked. In the test logs it
   separated all slow guessing from all scheduled jobs, and those jobs caused 26
   of the forest's 72 false alarms. I have not tested a detector that uses it.
   ([failures](docs/failures.md))
5. **A synthetic lab leaks shortcuts that flatter a model.** Checking each
   feature alone exposed giveaways, such as beacons that always sent 26 bytes
   and symbols that appeared only in attack searches. After harder normal traffic
   was added and everything was recorded again, average precision on the
   development sessions fell from 0.92 to 0.82, though not all of that is due to
   the harder traffic. One shortcut is still there: quiet DNS attacks always use
   names of eight characters. ([features](docs/ml/features.md))
6. **Careful method matters as much as the detectors.** Checking that each
   attack really worked exposed a quiet SQL injection that was encoded twice and
   stole nothing. Recordings also stopped too early at first, and unfinished
   checksums made working rules look broken. Freezing the detectors before the
   test and repeating the whole experiment made the results easier to trust.

## Licence

[MIT](LICENSE)
