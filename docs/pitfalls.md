# Ten pitfalls, and how this project handles them

The pitfalls come from Arp and others, 2022 (see [reading](reading.md)). Two
are not avoided, and three are avoided only in part.

| Pitfall | Avoided? | In this project |
|---|---|---|
| 1. Sampling bias | **No** | All traffic is made by scripts on one small network. It does not represent a real network, and attacks fill 25% of the test windows, which is far too many. |
| 2. Label inaccuracy | Yes | The labels come from the plan that made the traffic. `make verify` checks that every labelled attack is in its capture. Name lookups by attackers are unclear cases, so they are left out and counted. |
| 3. Data snooping | In part | The detectors were frozen and pushed before the test sessions were recorded, and sessions are never split. But the same program made both sets, so the test is easier than new traffic from elsewhere. |
| 4. Spurious correlations | In part | Checking each feature alone exposed giveaways of the lab, and the normal traffic was made harder. One is known to remain: quiet DNS attacks always use names of eight characters. See [features](ml/features.md). |
| 5. Biased parameter selection | Yes | Settings and thresholds were chosen on development sessions only. One table in the results moves thresholds using the answers, and says so. |
| 6. Inappropriate baseline | Yes | The models are compared with a simple statistical baseline and with rules that use no learning. |
| 7. Inappropriate measures | Yes | The results give precision, recall, false alarms per hour and attacks caught, with intervals. Accuracy is not used. |
| 8. Base rate fallacy | Yes | The results work out how many alerts would be real if 1 window in 10,000 were an attack. |
| 9. Lab-only evaluation | In part | The frozen v1.0 detectors were also tested with no retraining on three public Stratosphere Lab captures (`CTU-Normal-28` and CTU-13 Neris and Virut; see [external-ctu13.md](results/external-ctu13.md)), where lab-trained ML models flagged normal web browsing more often than real malware. Nothing was tested on a live enterprise network. |
| 10. Inappropriate threat model | In part | Every attack has a quiet version, and each [detection page](detections/README.md) says how an attacker could avoid the rule. No attacker who studies the models, or poisons their training data, was tested. |
