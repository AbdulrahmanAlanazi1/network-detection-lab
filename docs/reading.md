# Reading behind this project

Three papers shaped how the experiment was set up. Each summary is five lines,
followed by what the project took from it.

## Sommer and Paxson, 2010

Robin Sommer and Vern Paxson, "Outside the Closed World: On Using Machine
Learning for Network Intrusion Detection", IEEE Symposium on Security and
Privacy, 2010. [PDF](https://www1.icsi.berkeley.edu/pubs/networking/outsidethe10.pdf)

1. Machine learning is good at finding things like those it has seen, but
   intrusion detection asks it to find things it has never seen.
2. Mistakes cost more here than in most uses: false alarms waste an analyst's
   time, and a missed attack can do serious damage.
3. An anomaly detector says that traffic is unusual, not that it is an attack
   or what to do about it. The authors call this the semantic gap.
4. Normal traffic varies so much that "normal" is hard to define, and good
   public data for testing is rare.
5. They do not reject machine learning. They advise a narrow goal, a clear
   threat model, and understanding what the system really does.

**Used here:** each mistake is explained from the logs in
[failures.md](failures.md), and the random forest is tested on attack types it
has never seen.

## Arp and others, 2022

Daniel Arp and others, "Dos and Don'ts of Machine Learning in Computer
Security", USENIX Security Symposium, 2022.
[PDF](https://arxiv.org/pdf/2010.09470)

1. The authors name ten common pitfalls in security research that uses machine
   learning.
2. They reviewed 30 papers from top security conferences, and every one had at
   least three of the pitfalls.
3. Sampling bias was the most common, at least partly present in about 90% of
   the papers.
4. In one of four case studies, a simple boxplot method did as well as a
   complex neural network at detecting network attacks.
5. The results of such work can look much better than they are, so the authors
   give advice for avoiding each pitfall.

**Used here:** [pitfalls.md](pitfalls.md) goes through all ten. The case study
is also why the project has a simple baseline.
