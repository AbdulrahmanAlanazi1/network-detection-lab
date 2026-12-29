# network-detection-lab

**Question:** on the same traffic, how do detection rules I can read compare
with a machine learning detector, at the same false alarm budget, and where
does each one fail?

This project is in progress. The [rules](docs/detections/README.md) and the
[learning detectors](docs/ml/README.md) were frozen, and then tested on 24 new
sessions. See the [results](docs/results/README.md) and
[where each detector failed](docs/failures.md).

## Safety

The shop website and the SSH account in this repo are deliberately weak. Run
them only through the commands below, which keep them on a Docker network with
no route to the internet or to your computer. The attack runner refuses to
start if that isolation is missing.

## Run it

You need Linux, Docker with Compose, `make` and Python 3.12 or newer with the
`venv` module.

```
make demo       # one short session with a port scan, watched live by both sensors
make test       # every test
make evaluate   # rebuild every result table and chart from saved data
make clean      # remove everything the lab created
```

## If a sensor seems blind

Packets between containers have unfinished checksums, because the sending
computer leaves that work for a network card they never reach. Suricata and
Zeek ignore such packets when they read a saved capture, which looks exactly
like a rule that does not work. Use `suricata -k none` and `zeek -C`. Live
Zeek needs `-C` too. `tests/sensors/test_checksums.py` proves the difference
for saved captures.
