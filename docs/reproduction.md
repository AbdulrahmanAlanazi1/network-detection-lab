# Running the whole experiment again

On 29 December 2026, `make reproduce` recorded all 44 sessions again, trained
the models again and ran the test again, using the code of commit `fc2c840`.
It took just under 3 hours with four sessions at a time, and was stopped and
continued once on the way.

| | Published | Repeated |
|---|---|---|
| Rules, loud and quiet attacks caught | 36 and 12 of 36 | 36 and 12 of 36 |
| Rules, false alarms | 22 | 23 |
| Baseline, caught | 30 and 12 | 30 and 12 |
| Baseline, false alarms | 25 | 25 |
| Isolation Forest, caught | 30 and 14 | 30 and 14 |
| Isolation Forest, false alarms | 66 | 62 |
| Random forest, caught | 36 and 31 | 36 and 31 |
| Random forest, false alarms | 72 | 80 |
| Random forest at the rules' number of false alarms, caught | 34 and 23 | 34 and 24 |
| Random forest on attack types it has never seen | 0 of 72 | 0 of 72 |

The models are shown at the equal budget. The strict random forest changed the
most: it caught 34 and 24 attacks instead of 29 and 22, and flagged 3.5% of
normal windows instead of 1.4%. Its limit rests on the few highest scores of
normal traffic, so small changes move it.

## What this does and does not show

It shows that the experiment can be repeated, and that small differences in
timing do not change the conclusions. It is not new evidence. The seeds are the
same, so the same attacks and users ran again in the same order. The published
numbers stay those of the first test.
