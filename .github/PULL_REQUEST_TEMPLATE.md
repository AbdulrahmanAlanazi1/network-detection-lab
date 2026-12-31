## Summary
Describe what this pull request changes and why.

## Checklist
- [ ] `make lint` passes
- [ ] `make test-unit` passes
- [ ] `make evaluate && git diff --exit-code docs/` passes
- [ ] Frozen v1.0 files (`rules/`, `ml/frozen/`, `data/tables/`) are untouched (or this is a clearly labelled new version)
- [ ] Safety checks and Docker network isolation are intact (`make test-lab` run if `lab/`, `traffic/`, or `compose.yaml` changed)
