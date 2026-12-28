.PHONY: help demo test test-unit lint clean

help:
	@echo "make demo       run one short session with live Suricata and Zeek"
	@echo "make test       run every test (needs Docker)"
	@echo "make test-unit  run only the tests that do not need Docker"
	@echo "make lint       check code style"
	@echo "make sessions   create the development sessions (long: 15 min each)"
	@echo "make verify     check every labelled episode is really in its pcap"
	@echo "make clean      remove containers, networks, lab images and session output"

demo:
	python3 -m lab.demo

sessions: .venv
	.venv/bin/python -m lab.make_sessions --stage dev --count 12 --duration 900 --jobs 2

verify: .venv
	.venv/bin/python -m lab.verify

.venv: requirements-dev.txt
	python3 -m venv .venv
	.venv/bin/pip install --quiet --requirement requirements-dev.txt
	touch .venv

test: .venv
	.venv/bin/pytest

test-unit: .venv
	.venv/bin/pytest -m "not docker"

lint: .venv
	.venv/bin/ruff check .
	.venv/bin/ruff format --check .

clean:
	python3 -c "from lab.stack import Stack; Stack().remove()"
	docker images --quiet "detection-lab/*" | sort -u | xargs -r docker rmi --force
	rm -rf out data/dev data/test .venv .pytest_cache .ruff_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
