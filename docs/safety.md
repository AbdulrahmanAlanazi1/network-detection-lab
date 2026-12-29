# Safety notice

This repo holds a deliberately weak website, a weak SSH account and scripts
that attack them. They are for learning on your own computer.

- **Run them only with the `make` commands.** Those keep everything on a Docker
  network with no route to the internet, and with no way to reach the computer
  that runs it.
- **Never put the shop or the SSH server on a real network.** The shop has a
  real SQL injection flaw, and the SSH password is written in this repo.
- **Do not change the attack scripts to aim at anything else.** Attacking a
  system without its owner's permission is a crime in most countries, including
  under the Computer Misuse Act 1990 in the UK.

## What stops an accident

| Protection | How it works | Tested by |
|---|---|---|
| No route out | The network is `internal`, and its gateway mode is `isolated` | `tests/safety` |
| No choice of target | The attack scripts have no option for a target | `tests/safety` |
| Check of the target | The target's name must lead to an address in 10.77.0.0/16 | `tests/safety`, `tests/unit/test_safety_checks.py` |
| Check of the internet | Connections to outside addresses must fail with "no route". A timeout counts as unsafe, because the packet may have left. | the same |
| Check of the host | The computer running the lab must not answer | the same |
| No open ports | No port of the lab is published to the host | visible in `compose.yaml` |

An attack stops before it sends anything to the target if one check fails.

## What is simulated

There is no malware here. The beacon posts random bytes to another lab
container, and the DNS script hides random letters in names. Every password,
user and product is made up for the lab.
