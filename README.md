# network-detection-lab

**On the same traffic, how do detection rules I can read compare with a machine
learning detector, at the same false alarm budget, and where does each one
fail?**

The rules caught all 36 loud attacks and 12 of 36 quiet ones, and a random
forest set to about the same number of false alarms caught 34 and 23. At the
limit chosen before the test, the forest caught 36 and 31, but it raised 72
false alarms against 22 for the rules. It caught none of the 72 attacks when
their type was left out of its training, so it found variations of what it knew
and nothing new.

![A run of make demo: a port scan is caught by Suricata and Zeek](docs/demo.gif)

*A real run of `make demo`, with the waiting times cut short.*

## How it fits together

```mermaid
flowchart LR
  subgraph sealed["Sealed Docker network, no route out"]
    clients["Clients: normal users and attacks,<br/>same image, random addresses"]
    subgraph shared["One shared network namespace"]
      servers["Shop, SSH, DNS and collector"]
      capture["Capture"]
    end
    clients --> servers
    servers -.-> capture
  end
  capture --> pcap["Saved packets"]
  pcap --> suricata["Suricata"]
  pcap --> zeek["Zeek"]
  suricata --> rules["Alerts from rules"]
  zeek --> rules
  zeek --> features["Features per pair of computers per minute"]
  features --> models["Baseline, Isolation Forest, random forest"]
  rules --> score["Same scoring for all"]
  models --> score
  labels["Answer key"] --> score
```

The sensors work inside the servers' network namespace, because a container on
a Docker network does not see traffic between other containers. The answer key
only meets the alerts at the scoring step, so no detector can read it.

