# Development sessions

These 12 sessions are built by `make sessions` from the seeds below. The
pcaps are not in git (see data/README.md); regenerate them from the seeds.
The hashes are of the 15-minute sessions generated during Stage 2. The pcaps
are not byte-for-byte reproducible, so a fresh run matches in structure but
not in hash (see data/README.md on length).

| Session | Kind | Seed | Subnet | Episodes | Attacks | pcap SHA-256 |
|---|---|---|---|---|---|---|
| dev-00 | normal | 1000 | 10.77.1.0/24 | 9 | 0 | `03292e34fb6e9f44…` |
| dev-01 | attack | 1001 | 10.77.2.0/24 | 10 | 4 | `b9059ae56dfdd431…` |
| dev-02 | attack | 1002 | 10.77.3.0/24 | 15 | 5 | `4ec76ed4767a0774…` |
| dev-03 | normal | 1003 | 10.77.4.0/24 | 9 | 0 | `78d179796b9b391a…` |
| dev-04 | attack | 1004 | 10.77.5.0/24 | 12 | 3 | `e004a8d39bf9823b…` |
| dev-05 | attack | 1005 | 10.77.6.0/24 | 14 | 5 | `caf811c9aa63528a…` |
| dev-06 | normal | 1006 | 10.77.7.0/24 | 8 | 0 | `4451f06b136fb52c…` |
| dev-07 | attack | 1007 | 10.77.8.0/24 | 11 | 5 | `03f1e60a85947e97…` |
| dev-08 | attack | 1008 | 10.77.9.0/24 | 13 | 3 | `db3c9201e5a18911…` |
| dev-09 | normal | 1009 | 10.77.10.0/24 | 7 | 0 | `84138e4a74fbd6b1…` |
| dev-10 | attack | 1010 | 10.77.11.0/24 | 14 | 4 | `c73b7511f22eb55f…` |
| dev-11 | attack | 1011 | 10.77.12.0/24 | 13 | 5 | `c69c1efb0940a54c…` |
