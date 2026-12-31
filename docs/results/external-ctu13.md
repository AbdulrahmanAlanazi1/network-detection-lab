# External public dataset test (Stratosphere Lab / CTU-13)

Written by `python3 -m evaluation.external_eval` using the **frozen v1.0**
Suricata rules, Zeek scripts, 19-feature extractor, and ML models from
`ml/frozen/` with **no retraining and no threshold adjustments**.

This test directly probes Pitfall 9 (lab-only evaluation) from
[docs/pitfalls.md](../pitfalls.md): how do detectors built and tuned on a small
synthetic lab behave when handed real-world captures from an unrelated network?

## Captures tested

All captures come from the public Stratosphere Lab Malware Capture Facility
Project (Czech Technical University in Prague, CTU-13 and CTU-Normal datasets).
Because the captures are large (223 MB total), they are downloaded locally into
`out/external/` rather than committed to git.

| Capture | Traffic type | Size | Duration | Host pairs | Windows | Key Zeek logs |
| --- | --- | --- | --- | --- | --- | --- |
| CTU-Normal-28 (Alexa top 1,000) | normal | 137 MB | 47.7 min | 716 | 1,459 | conn: 11,543, http: 1,621, dns: 9,038, ssl: 2,697 |
| CTU-13 Scenario 1 (Neris botnet) | malware | 56 MB | 285.0 min | 4,239 | 16,916 | conn: 31,735, http: 1,377, dns: 59,413, ssl: 63 |
| CTU-13 Scenario 5 (Virut botnet) | malware | 30 MB | 20.1 min | 193 | 331 | conn: 1,549, http: 135, dns: 163, ssl: 72 |

## Windows flagged by each frozen v1.0 detector

For `CTU-Normal-28` (normal web browsing of Alexa Top 1,000 sites, zero
attacks), **every flagged window is a false alarm**. For the two CTU-13 botnet
captures (recorded on infected VMs running real Neris and Virut malware, which
also generate background OS and DNS traffic), flagged windows show how much of
the unfamiliar real-world malware traffic trips the lab-trained detectors.

| Detector | CTU-Normal-28 (Alexa top 1,000) | CTU-13 Scenario 1 (Neris botnet) | CTU-13 Scenario 5 (Virut botnet) |
| --- | --- | --- | --- |
| Rules | 8 / 1,459 (0.5%) | 41 / 16,916 (0.2%) | 5 / 331 (1.5%) |
| Baseline, equal | 199 / 1,459 (13.6%) | 382 / 16,916 (2.3%) | 42 / 331 (12.7%) |
| Isolation Forest, equal | 181 / 1,459 (12.4%) | 1,068 / 16,916 (6.3%) | 40 / 331 (12.1%) |
| Random forest, equal | 166 / 1,459 (11.4%) | 1,109 / 16,916 (6.6%) | 33 / 331 (10.0%) |
| Baseline, strict | 123 / 1,459 (8.4%) | 167 / 16,916 (1.0%) | 30 / 331 (9.1%) |
| Isolation Forest, strict | 54 / 1,459 (3.7%) | 5 / 16,916 (0.0%) | 2 / 331 (0.6%) |
| Random forest, strict | 52 / 1,459 (3.6%) | 91 / 16,916 (0.5%) | 1 / 331 (0.3%) |
| Rules OR Random forest (strict) | 57 / 1,459 (3.9%) | 132 / 16,916 (0.8%) | 6 / 331 (1.8%) |

## Which v1.0 rules fired

| Capture | Rules that fired (alert count) |
| --- | --- |
| CTU-Normal-28 (Alexa top 1,000) | `LabBeacon::Regular_Requests` (5), `LabDNS::High_Volume` (3) |
| CTU-13 Scenario 1 (Neris botnet) | `1000001` (42) |
| CTU-13 Scenario 5 (Virut botnet) | `1000001` (6) |

## What this domain-shift test shows

- **Real-world traffic breaks lab-tuned thresholds immediately.** Normal web
  browsing across real internet hosts (`CTU-Normal-28`) produces patterns,
  HTTPS connections, CDN lookups, and HTTP 404s that never existed in the
  synthetic lab, pushing false alarms far outside the lab's calibrated budget.
- **Unseen malware families do not match lab-only training assumptions.**
  Neris and Virut generate real botnet C2, fast-flux DNS, spam, and probing
  from outside the six synthetic attack scripts. Rules only fire when a
  specific signature or threshold is actually crossed (such as port scanning,
  high DNS volume, or regular HTTP requests), and the supervised models reflect
  domain shift rather than general threat understanding.
- **Honest conclusion:** strong in-lab precision and recall do not transfer
  automatically to real networks without re-tuning, allow-listing, and training
  on traffic from the target environment.

## Dataset citation

Garcia, Sebastian; Grill, Martin; Stiborek, Jan; Zunino, Alejandro (2014).
"An empirical comparison of botnet detection methods." *Computers & Security*,
45, 100-123. Public captures retrieved from https://mcfp.felk.cvut.cz/publicDatasets/.
