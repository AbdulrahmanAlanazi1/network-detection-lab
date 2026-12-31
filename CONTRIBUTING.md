# Contributing

Contributions that improve the lab, add detection rules or experiments, or fix
bugs are welcome.

## Safety first

This repository contains a deliberately vulnerable web shop, a weak SSH
account, and attack scripts. Read [docs/safety.md](docs/safety.md) and
[SECURITY.md](SECURITY.md) before changing anything in `lab/` or `traffic/`.

- Never add a target flag or allow attack scripts to run outside `10.77.0.0/16`.
- Never publish a lab container port to the host or remove `internal: true` or
  `gateway_mode_ipv4: isolated` from `compose.yaml`.
- Run `make test-lab` after any change that touches networking, Dockerfiles, or
  safety checks.

## Keep the v1.0 experiment frozen

The published v1.0 results were recorded after tagging `detectors-frozen`. To
keep those numbers reproducible:

- Do not edit `rules/`, `ml/frozen/`, `data/tables/dev.csv`, or
  `data/tables/test.csv` unless you are running a separate, clearly labelled
  versioned experiment.
- Put experimental rules in `rules_v2/` and follow-up analyses in separate
  modules (for example `evaluation/v2_study.py`).

## Development workflow

1. Create a branch from `main`.
2. Make focused commits with a short subject line and a clear body explaining
   why the change was made.
3. Run the checks before opening a pull request:

```
make lint
make test-unit
make evaluate && git diff --exit-code docs/
```

If you changed Dockerfiles, sensors, or rules, also run:

```
make test-rules
make test-lab
```

4. Keep any new detection rules free of lab-specific giveaways (such as
   `10.77.*`, `shop.lab`, or fixed endpoints); `tests/rules/` checks this
   automatically.
