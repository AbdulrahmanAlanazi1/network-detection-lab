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

## Axelsson, 2000

Stefan Axelsson, "The Base-Rate Fallacy and the Difficulty of Intrusion
Detection", ACM Transactions on Information and System Security, volume 3,
number 3, pages 186 to 205, 2000.
[PDF](https://www.profsandhu.com/cs6393_s20/p186-axelsson.pdf)

1. Attacks are rare, so even a small false alarm rate can produce far more
   false alarms than real ones.
2. His example is a small site with one or two attacks a day, so that about 2
   in 100,000 events belong to an attack.
3. With perfect detection and a false alarm rate of 1 in 100,000, only about
   66% of the alarms would be real.
4. At a false alarm rate of 1 in 1,000, that falls to about 2%.
5. He concludes that the false alarm rate, not the detection rate, is what
   limits an intrusion detection system.

**Used here:** the [results](results/README.md) include the same calculation
for attacks in 1 of 10,000 windows, and every comparison is made at a stated
number of false alarms.
