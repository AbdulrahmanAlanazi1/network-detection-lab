# The learning detectors

The rules are written by hand. These three detectors learn from the
development sessions instead.

| Detector | Learns from | The idea |
|---|---|---|
| Baseline | normal use only | How many times higher than usual is the most unusual count? |
| Isolation Forest | normal use only | Unusual windows are easy to separate from the rest with a few random cuts |
| Random forest | normal use and labelled attacks | Many decision trees vote on whether a window looks like a known attack |

All three get one row of numbers for each pair of computers in each minute.
[features.md](features.md) explains every number. They return one score, and a
threshold turns the score into an alert.

## How it is kept fair

- **Whole sessions stay together.** Windows from one session are alike. If some
  were used for learning and others for checking, the check would be too easy.
  So a session is always scored by a detector that has not seen any of it.
- **Settings and thresholds come from development sessions only.** The test
  sessions are recorded after everything is frozen.
- **The Isolation Forest never learns from attacks, but its settings were chosen
  with their help.** Someone without labelled attacks could not do that.
- **The random forest is also tested on attacks it has never seen.** Each attack
  type is left out of the training once.

## Two false alarm budgets

A rule either alerts or does not. A model has a dial: a lower threshold catches
more attacks and raises more false alarms. To compare them, the dial is set by
a budget.

- **Equal:** the model may flag as large a share of normal windows as the rules
  did on the development sessions.
- **Strict:** the model may flag 1% of normal windows.

## Files

- `ml/detectors.py`: the three detectors
- `ml/train.py`: chooses settings and thresholds, and saves the result
- `ml/frozen/detectors.joblib`: the trained detectors
- `ml/frozen/frozen.json`: thresholds, settings, versions and fingerprints
- [development-results.md](development-results.md): how they did on the
  development sessions

A joblib file can hide code that runs when it is opened. The evaluation checks
its fingerprint first. Do not open one from someone you do not trust.
