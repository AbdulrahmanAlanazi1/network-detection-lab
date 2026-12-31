# network-detection-lab

**How do human-readable detection rules compare with machine learning when both
analyse the same network traffic under the same false alarm budget, and where
does each approach fail?**

**[See the results page](https://abdulrahmanalanazi1.github.io/network-detection-lab/)**,
which shows every test attack minute by minute.

The rules caught all 36 loud attacks and 12 of 36 quiet ones, and a random
forest set to about the same number of false alarms caught 34 and 23. At the
limit chosen before the test, the forest caught 36 and 31, but it raised 72
false alarms against 22 for the rules. It caught none of the 72 attacks when
their type was left out of its training, so it found variations of what it knew
and nothing new.

![A run of make demo: a port scan is caught by Suricata and Zeek](docs/demo.gif)

*A real run of `make demo`, with the waiting times cut short.*

## How it fits together

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img src="docs/architecture.svg" alt="Clients and servers talk inside a sealed Docker network. The captured packets go to Suricata and Zeek. Both feed the rule alerts, and Zeek also feeds the models. Alerts and models are scored in the same way against the answer key.">
</picture>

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
| `make score-sample` | Runs the frozen rules and models on the committed sample capture |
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
- The [web report](https://abdulrahmanalanazi1.github.io/network-detection-lab/)
  (also saved in [docs/index.html](docs/index.html) for offline viewing)
- [ATT&CK coverage](docs/attack-coverage.md), including what is not covered
- An [incident report](docs/incident-report.md) written from one test session
- [v2.0 follow-up study and extensions](docs/v2-experiments.md) (hybrid Rules +
  ML detectors, calibrated models, SSH `auth_success`, Sigma rules, and ECS
  export, keeping v1.0 frozen)
- [External public dataset test (Stratosphere Lab / CTU-13)](docs/results/external-ctu13.md):
  frozen v1.0 rules had 0.5% false alarms on real browsing while lab-trained
  ML models flagged normal browsing (3.6% to 13.6%) more often than real malware

## How it was measured

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/timeline-dark.svg">
  <img src="docs/timeline.svg" alt="Timeline: 20 development sessions are recorded and used to tune rules and train models, then everything is frozen under tag detectors-frozen before 24 new test sessions are recorded and scored once.">
</picture>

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

- **All traffic is synthetic.** Scripts play the users as well as the attackers.
- **The view is narrow.** There is one small network and one place to watch it
  from.
- **The attacks and the rules come from the same project.** The rules may fit
  these attacks better than others.
- **The test is easier than new traffic would be.** The development and test
  sessions come from the same generator.
- **The sample is small.**
- **Some lab habits remain that a model can learn.** The clearest is that quiet
  DNS attacks always use names of eight characters.
- **These results do not predict performance on a real network.**

## What I learned

**A good score can hide a big weakness.** The random forest caught 31 of 36
quiet attacks, far more than the rules. When I left an attack type out of its
training, it caught 0 of 72. It had learned the attacks it was shown, not what
an attack is.

**Rules are easier to trust, and easy to avoid.** I can read a rule and say
exactly why it alerted. But most quiet attacks got past mine, and a normal health
check looks the same as a beacon to a rule that only looks at timing.

**False alarms matter as much as catches.** The random forest raised 72 of them
and the rules 22. On a real network, where attacks are rare, almost every alert
from any of these detectors would be false.

**A test can be wrong without looking wrong.** One SQL injection stole nothing,
because its text was encoded twice, and the first check did not notice. Some
normal traffic was so tidy that a model could cheat. Unfinished checksums made
working rules look broken. Now I ask what a check really proves.

**A small detail in code decides whether an attack works.** The search page
pastes user text into its SQL and can be attacked. The login page uses
placeholders and cannot.

**What I would do next.** I would use Zeek's estimate of whether an SSH login
worked, which no detector here uses. I would also vary the length of the names
in the quiet DNS attack, and test the same detectors on public traffic that I
did not create.

## Licence

[MIT](LICENSE)
