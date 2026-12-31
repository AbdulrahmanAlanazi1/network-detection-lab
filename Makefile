.PHONY: help demo sessions verify tune table train freeze test-sessions test-table evaluate score-sample v2-study reproduce samples images test test-unit test-rules test-lab lint clean

help:
	@echo "make demo       run one short session with live Suricata and Zeek"
	@echo "make test       run every test (needs Docker)"
	@echo "make test-unit  run only the tests that do not need Docker"
	@echo "make test-rules run only the tests of the detection rules"
	@echo "make test-lab   run only the tests of the lab and its captures"
	@echo "make tune       show how the rules behave on the development sessions"
	@echo "make table      save the development windows in one small table"
	@echo "make train      show how the learning detectors do on that table"
	@echo "make freeze     train them for good and save them, before the test"
	@echo "make test-sessions  create the test sessions (long: 15 min each)"
	@echo "make test-table     save the test windows and the rules' alerts in a table"
	@echo "make evaluate   score the frozen detectors on the test sessions"
	@echo "make score-sample   run frozen rules and models on the sample capture"
	@echo "make v2-study   run post-v1.0 hybrid and calibrated-model study"
	@echo "make reproduce  repeat the whole experiment in out/reproduce (about 3 hours)"
	@echo "make samples    cut the rule tests' small captures from those sessions"
	@echo "make lint       check code style"
	@echo "make sessions   create the development sessions (long: 15 min each)"
	@echo "make verify     check every labelled episode is really in its pcap"
	@echo "make clean      remove containers, networks, lab images and session output"

demo:
	python3 -m lab.demo

sessions: .venv
	.venv/bin/python -m lab.make_sessions --stage dev --count 20 --duration 900 --jobs 4

verify: .venv
	.venv/bin/python -m lab.verify

tune: .venv
	.venv/bin/python -m detect.tune --write

table: .venv
	.venv/bin/python -m evaluation.table --stage dev

train: .venv
	.venv/bin/python -m ml.train

freeze: .venv
	.venv/bin/python -m ml.train --freeze

test-sessions: .venv
	.venv/bin/python -m lab.make_sessions --stage test --count 24 --duration 900 --jobs 4

test-table: .venv
	.venv/bin/python -m evaluation.table --stage test

evaluate: .venv
	.venv/bin/python -m evaluation.evaluate
	.venv/bin/python -m evaluation.report

score-sample: .venv
	.venv/bin/python -m evaluation.score_pcap

v2-study: .venv
	.venv/bin/python -m evaluation.v2_study

# Works in a copy, so the published detectors and results are never replaced.
# Run it again to carry on after an interruption.
reproduce:
	test -d out/reproduce || git clone --quiet . out/reproduce
	$(MAKE) -C out/reproduce sessions table freeze test-sessions test-table evaluate
	@echo "Compare out/reproduce/docs/results/README.md with docs/results/README.md"

samples: .venv
	.venv/bin/python -m tests.cut_samples

images:
	docker compose --profile build-only build --quiet

.venv: requirements-dev.txt requirements.txt
	python3 -m venv .venv
	.venv/bin/pip install --quiet --requirement requirements-dev.txt
	touch .venv

test: .venv images
	.venv/bin/pytest

test-unit: .venv
	.venv/bin/pytest -m "not docker"

test-rules: .venv
	.venv/bin/pytest tests/rules

test-lab: .venv images
	.venv/bin/pytest tests/safety tests/sensors

lint: .venv
	.venv/bin/ruff check .
	.venv/bin/ruff format --check .

clean:
	python3 -c "from lab.stack import Stack; Stack().remove()"
	docker images --quiet "detection-lab/*" | sort -u | xargs -r docker rmi --force
	rm -rf out data/dev data/test .venv .pytest_cache .ruff_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
