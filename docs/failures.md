# Where the detectors failed

Four missed attacks and four false alarms from the test sessions, with the log
lines behind each one. All are real records, shortened to the useful columns.
Times are seconds since 1970, and `gap` is the time since the line above.

`python3 -m evaluation.explain` lists every mistake of every detector. Add
`--logs test-01 --pair 11` to print all records of one pair of computers. Both
need Docker and the test captures in `data/test/`.

The detectors were frozen before these sessions existed, so nothing here has
been fixed. Each part says what could help, as an idea that was not tested.

## Missed attacks

### 1. Slow password guessing, missed by every detector

Session `test-01`, episode `ep04`. The attacker tries six passwords, one every
56 seconds.

```
time          client       server      service  auth_success  gap
1798515424.8  10.77.2.233  10.77.2.10  ssh      (not set)
1798515480.5  10.77.2.233  10.77.2.10  ssh      (not set)     55.6
1798515536.1  10.77.2.233  10.77.2.10  ssh      (not set)     55.7
1798515591.8  10.77.2.233  10.77.2.10  ssh      (not set)     55.7
1798515647.4  10.77.2.233  10.77.2.10  ssh      (not set)     55.7
1798515703.1  10.77.2.233  10.77.2.10  ssh      (not set)     55.7
```

**Why the rule missed it.** It needs 10 SSH connections in 60 seconds. This
attack makes one or two.

**Why the random forest missed it.** Its highest score was 0.43, and the
threshold is 0.56. The five slow guessing attacks in the development sessions
had gaps of 32 to 48 seconds. In the test it caught the three with gaps inside
that range (36, 38 and 47 seconds) and missed the three outside it (31, 53 and
56 seconds). That fits a model that learned the timing of a few examples
instead of the idea of guessing, though six attacks are too few to prove it.

**What could help.** Zeek's own log already held a clue. It estimates from
packet sizes whether a login worked. It marked no login as successful in all
six slow guessing attacks, and every login as successful in all 17 scheduled
jobs of the test. No feature or rule here uses that field. Leaving it out was a
design mistake, found only after the freeze.

### 2. Small amounts of data hidden in DNS, missed by the rules

Session `test-01`, episode `ep07`. The attacker sends 48 characters in six
lookups.

```
time          client       server      query                 gap
1798515492.6  10.77.2.197  10.77.2.53  cdurfe42.syncbox.lab
1798515513.0  10.77.2.197  10.77.2.53  n4lrivog.syncbox.lab  20.4
1798515533.4  10.77.2.197  10.77.2.53  h70ivkbk.syncbox.lab  20.4
1798515553.8  10.77.2.197  10.77.2.53  tgzt9ris.syncbox.lab  20.4
1798515574.3  10.77.2.197  10.77.2.53  gel53rwi.syncbox.lab  20.4
1798515594.7  10.77.2.197  10.77.2.53  3c7sovtg.syncbox.lab  20.4
```

**Why the rule missed it.** It alerts at 500 characters under one domain in
five minutes. A limit near 48 would also flag ordinary lookups.

**The random forest caught it, but do not trust that much.** It scored 0.92.
The attack always uses names with exactly eight characters, which is a habit of
this lab and an easy thing to learn (see [features](ml/features.md)). An
attacker who varies the length may not be caught.

### 3. A beacon with random timing, missed by the rules

Session `test-01`, episode `ep14`.

```
time          client       server      request       gap
1798515291.0  10.77.2.228  10.77.2.20  POST /beacon
1798515326.3  10.77.2.228  10.77.2.20  POST /beacon  35.3
1798515357.2  10.77.2.228  10.77.2.20  POST /beacon  30.9
1798515382.3  10.77.2.228  10.77.2.20  POST /beacon  25.1
1798515405.6  10.77.2.228  10.77.2.20  POST /beacon  23.3
1798515427.2  10.77.2.228  10.77.2.20  POST /beacon  21.6
1798515444.5  10.77.2.228  10.77.2.20  POST /beacon  17.3
1798515473.1  10.77.2.228  10.77.2.20  POST /beacon  28.6
```

**Why the rule missed it.** It alerts when the gaps differ from their average
by 10% or less. Here they differ by about 18%. A higher limit would catch this
beacon, but the rule already flags innocent programs at 10% (see false alarms
1 and 2).

**The random forest caught it late.** Its scores were 0.53, 0.53, 0.17 and
0.67, so only the fourth minute passed the threshold of 0.56. It missed two of
the six beacons like this.

### 4. A fast port scan, missed by a model that had never seen one

Session `test-01`. The attacker tries 300 ports in a moment.

```
time          client       server      port  result
1798515664.2  10.77.2.121  10.77.2.10  667   refused
1798515664.2  10.77.2.121  10.77.2.10  312   refused
1798515664.2  10.77.2.121  10.77.2.10  606   refused
1798515664.2  10.77.2.121  10.77.2.10  699   refused
... 296 more
```

Both port scan rules alerted. The random forest that trained with port scans
scored this minute 0.97. The one that trained without them scored it 0.35, far
below its threshold of 0.61.

**Why.** A random forest learns what separates the attacks it was shown from
normal traffic. It has no idea of "unusual". Hundreds of refused ports mean
nothing to it if no training attack looked like that. The same happened with
all 72 attacks in this check: none was caught when its type was left out.

**What could help.** The Isolation Forest, which trains only on normal
traffic, caught every port scan at the equal budget. The rules needed no
training examples either, but a person had to think of the attack first.

## False alarms

### 1. A health check looks like a beacon to the rules

Session `test-00`. A monitoring program asks whether the shop is up.

```
time          client       server      request      gap
1798515698.2  10.77.1.116  10.77.1.10  GET /health
1798515713.2  10.77.1.116  10.77.1.10  GET /health  15.0
1798515728.2  10.77.1.116  10.77.1.10  GET /health  15.0
1798515743.2  10.77.1.116  10.77.1.10  GET /health  15.0
1798515758.2  10.77.1.116  10.77.1.10  GET /health  15.0
1798515773.2  10.77.1.116  10.77.1.10  GET /health  15.0
1798515788.2  10.77.1.116  10.77.1.10  GET /health  15.0   <- alert
```

**Why.** The rule looks for regular timing, and this is perfectly regular. The
alert comes at the seventh request, which gives the six gaps the rule needs.
Health checks caused 20 of the rules' 22 false alarms.

**What could help.** On a real network, someone would add the known monitoring
server to an allow list. The rules here may not do that, because naming a lab
address would be a giveaway.

### 2. A news reader happens to be regular

Session `test-09`. A program checks for news with varying gaps. Some of its
pages have moved, so it gets 404 replies.

```
time          client        server       request                gap
1798517180.1  10.77.10.216  10.77.10.10  GET /
1798517212.7  10.77.10.216  10.77.10.10  GET /files/news.xml    32.6
1798517241.1  10.77.10.216  10.77.10.10  GET /files/news.xml    28.4
1798517273.0  10.77.10.216  10.77.10.10  GET /                  31.8
1798517302.0  10.77.10.216  10.77.10.10  GET /files/news.xml    29.1
1798517325.0  10.77.10.216  10.77.10.10  GET /                  23.0
1798517355.7  10.77.10.216  10.77.10.10  GET /files/offers.xml  30.7   <- alert
```

**Why.** The gaps vary, but these six differ from their average by only 8.3%,
which is under the limit of 10%. With only six gaps, chance can make a random
pattern look regular.

**What could help.** Waiting for more gaps would make this rarer, but it would
also delay the alert for a real beacon.

### 3. A scheduled job looks like password guessing to the random forest

Session `test-06`. A job logs in over SSH with the right password.

```
time          client       server      service  auth_success  gap
1798516255.3  10.77.7.191  10.77.7.10  ssh      true
1798516304.4  10.77.7.191  10.77.7.10  ssh      true          49.0
1798516353.4  10.77.7.191  10.77.7.10  ssh      true          49.0
1798516402.5  10.77.7.191  10.77.7.10  ssh      true          49.1
1798516451.5  10.77.7.191  10.77.7.10  ssh      true          49.0
```

**Why.** To the features, this and missed attack 1 are nearly the same: one SSH
connection a minute at a steady pace. The model scored this job up to 0.84 and
the real attack no higher than 0.43, so its order was wrong. Such jobs caused
26 of its 72 false alarms, more than anything else.

**What could help.** The `auth_success` column, as in missed attack 1. It is
Zeek's estimate and not proof, so it would need its own test.

### 4. A program that keeps retrying looks like a slow scan

Session `test-01`. A program looks for a database that is switched off. It
tries three ports in turn.

```
time          client       server      port   result   gap
1798515316.8  10.77.2.193  10.77.2.10  3306   refused
1798515348.1  10.77.2.193  10.77.2.10  27017  refused  31.3
1798515379.3  10.77.2.193  10.77.2.10  5432   refused  31.3
1798515410.6  10.77.2.193  10.77.2.10  3306   refused  31.3
1798515441.8  10.77.2.193  10.77.2.10  27017  refused  31.3
1798515473.1  10.77.2.193  10.77.2.10  5432   refused  31.3
... 3 more
```

**Why.** Refused connections to several ports are also how a slow scan begins.
The random forest scored the second minute 0.93. This caused 21 of its 72 false
alarms.

**Why the rules stayed silent.** The slow scan rule waits for 10 different
refused ports in 10 minutes, and this program only ever tries three. Here a
limit chosen by a person worked better than a learned one.
