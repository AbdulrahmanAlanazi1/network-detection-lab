# Security policy

This repository contains a deliberately vulnerable shop website, a deliberately
weak SSH account, and attack scripts built to test network detection inside a
sealed Docker network. Read [docs/safety.md](docs/safety.md) before running
anything.

## Out of scope (intentional by design)

The following weaknesses are part of the lab and are not security bugs:

- SQL injection in the shop's search page (`lab/target/app.py`)
- Plaintext passwords and unencrypted HTTP in the lab shop
- The weak SSH credentials in `lab/Dockerfile`
- The simulated attack scripts in `traffic/attacks.py`

Never expose these containers outside the lab's sealed Docker network.

## In scope (please report)

Please report anything that could weaken the lab's isolation or affect the host
machine running it, including:

- Any way for attack scripts to bypass `traffic/safety.py` or send packets
  outside `10.77.0.0/16`
- Any Docker configuration in `compose.yaml` or `lab/stack.py` that publishes a
  lab port to the host or allows internet egress
- Command injection, path traversal, or unsafe deserialisation in host-side
  scripts (`lab/`, `detect/`, `evaluation/`, `ml/`) or GitHub Actions workflows

## How to report a real issue

If you find an in-scope problem, please report it privately using the
**Report a vulnerability** button under **Advisories** in the **Security** tab
of this repository, or open an issue if it does not put users at risk.
