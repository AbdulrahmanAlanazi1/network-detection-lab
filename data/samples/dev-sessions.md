# Development sessions

These 20 sessions are built by `make sessions` from the seeds below. The
pcaps are not in git (see data/README.md); regenerate them from the seeds.
The hashes are of the 15-minute sessions generated during Stage 4, after more
giveaways were removed from the normal traffic (see docs/ml/features.md). The pcaps
are not byte-for-byte reproducible, so a fresh run matches in structure but
not in hash (see data/README.md on length).

| Session | Kind | Seed | Subnet | Episodes | Attacks | pcap SHA-256 |
|---|---|---|---|---|---|---|
| dev-00 | normal | 1000 | 10.77.1.0/24 | 9 | 0 | `633081148879ec2e…` |
| dev-01 | attack | 1001 | 10.77.2.0/24 | 11 | 5 | `2c6a5a8fdebd189f…` |
| dev-02 | attack | 1002 | 10.77.3.0/24 | 15 | 5 | `89042fcc2bd8b880…` |
| dev-03 | normal | 1003 | 10.77.4.0/24 | 9 | 0 | `0118662edb51d25e…` |
| dev-04 | attack | 1004 | 10.77.5.0/24 | 12 | 3 | `561c61b2ca31bea8…` |
| dev-05 | attack | 1005 | 10.77.6.0/24 | 12 | 3 | `03d24e01232526ed…` |
| dev-06 | normal | 1006 | 10.77.7.0/24 | 8 | 0 | `805cf9021e1733f6…` |
| dev-07 | attack | 1007 | 10.77.8.0/24 | 9 | 3 | `f8c1d6a5e06099dd…` |
| dev-08 | attack | 1008 | 10.77.9.0/24 | 15 | 5 | `3c2b9cf5f7e2fc8e…` |
| dev-09 | normal | 1009 | 10.77.10.0/24 | 7 | 0 | `8606b071826dabda…` |
| dev-10 | attack | 1010 | 10.77.11.0/24 | 13 | 3 | `289029c3f131899d…` |
| dev-11 | attack | 1011 | 10.77.12.0/24 | 12 | 4 | `23d602e7abfb490b…` |
| dev-12 | normal | 1012 | 10.77.13.0/24 | 8 | 0 | `3bb594f89539153c…` |
| dev-13 | attack | 1013 | 10.77.14.0/24 | 12 | 3 | `e24295ce6e76a7be…` |
| dev-14 | attack | 1014 | 10.77.15.0/24 | 14 | 4 | `357ec1b513a53d76…` |
| dev-15 | normal | 1015 | 10.77.16.0/24 | 6 | 0 | `21375fd2766b1fbb…` |
| dev-16 | attack | 1016 | 10.77.17.0/24 | 13 | 5 | `158fa9581eb255f2…` |
| dev-17 | attack | 1017 | 10.77.18.0/24 | 12 | 3 | `e9022554b18e1fc2…` |
| dev-18 | normal | 1018 | 10.77.19.0/24 | 9 | 0 | `36f945af98ca31f3…` |
| dev-19 | attack | 1019 | 10.77.20.0/24 | 11 | 5 | `bafdf56b4fc3993b…` |
