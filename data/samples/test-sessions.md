# Test sessions

These 24 sessions are built by `make test-sessions` from the seeds below, with
the code of commit `e5655c5`. They were recorded after the detectors were frozen
and pushed. The pcaps are not in git, and a fresh run matches in structure but
not in hash (see data/README.md).

Each session with attacks holds all six types, three loud and three quiet.

| Session | Kind | Seed | Subnet | Episodes | Attacks | pcap SHA-256 |
|---|---|---|---|---|---|---|
| test-00 | normal | 5000 | 10.77.1.0/24 | 7 | 0 | `b012e4ba2a3070e85127d82cb732029350d79a0bc164cb0bdce0bdf6498c5c47` |
| test-01 | attack | 5001 | 10.77.2.0/24 | 16 | 6 | `2310940a563d7d68c64d8b2dbed76344faa64634a43ba7441112472fed68bb66` |
| test-02 | normal | 5002 | 10.77.3.0/24 | 8 | 0 | `f00cb733c8fad412fad2bb40ddb0be6ec0d2a41ffef68d3506a0209a2c446f5e` |
| test-03 | attack | 5003 | 10.77.4.0/24 | 13 | 6 | `7e40f1268b697eb1cb660005a1cf99cdc03e9003433bd0be9b553e7a417e2659` |
| test-04 | normal | 5004 | 10.77.5.0/24 | 8 | 0 | `035073c97688f23faae0d05256e40ca23036b7e1f7fa01229b6f957cacc806fa` |
| test-05 | attack | 5005 | 10.77.6.0/24 | 13 | 6 | `322c32065088629655c209ee5432e247d1086d6f9c88c5ed17a30d5af6f05565` |
| test-06 | normal | 5006 | 10.77.7.0/24 | 7 | 0 | `2d8af8d77c1d18fcf39b66946f2750046dc5a7ee2274a76d5643689e886270f9` |
| test-07 | attack | 5007 | 10.77.8.0/24 | 13 | 6 | `ecd8e744b81821fd1078d02c618a91f539ad760f97ed5cee4aa9f1e5c2196ef2` |
| test-08 | normal | 5008 | 10.77.9.0/24 | 6 | 0 | `1230f2bf6dd224cbfcd7db7aaf0db1ce83419acbfb473ea9b312a8855f81bde4` |
| test-09 | attack | 5009 | 10.77.10.0/24 | 16 | 6 | `906a02ac4649735a0489eff209af5868ec5c2a772a9e49f97e31c9d8c1f50fa6` |
| test-10 | normal | 5010 | 10.77.11.0/24 | 8 | 0 | `4c302b02bfee1807b895df1ef1c9a082d51b708552a2e2526cee706f8681cdd9` |
| test-11 | attack | 5011 | 10.77.12.0/24 | 13 | 6 | `69382fa3ddfc0a3d8ef388e0e6498596f15382078f13a8f89f924015c06b3b38` |
| test-12 | normal | 5012 | 10.77.13.0/24 | 6 | 0 | `c634c6bbaf8753c8d63ca2bbad38345d594aa461fea53d6c9c7bf78574c0a355` |
| test-13 | attack | 5013 | 10.77.14.0/24 | 14 | 6 | `84ace25a5cf669e2e3fded3fda58dcb793974b2e493d8a9d652f613a404aca8f` |
| test-14 | normal | 5014 | 10.77.15.0/24 | 7 | 0 | `8570d57bdd48ed3af624ae6e3a8795531182d93d05cfaf92aff710b30f9a9754` |
| test-15 | attack | 5015 | 10.77.16.0/24 | 14 | 6 | `5e287a2685b91cace6717babbb1a76a6fe63d88435454061463c94fadfba3386` |
| test-16 | normal | 5016 | 10.77.17.0/24 | 10 | 0 | `8c2190e796727b426c7104f4d6ae1414b8fc7947d5624cc74eb519dca741a8a6` |
| test-17 | attack | 5017 | 10.77.18.0/24 | 16 | 6 | `b58c3ce44cb1da76968d3a12107d5438ec78578f243d72f4742ea2f39a5dfa01` |
| test-18 | normal | 5018 | 10.77.19.0/24 | 6 | 0 | `4e75015812415a9c9bb6e0962aea1bf1af5975eb77ff5f0ece00f526fcbd956e` |
| test-19 | attack | 5019 | 10.77.20.0/24 | 13 | 6 | `63f4da007e2139251da4877654dd1168e2aa3b0b2690fcb2fcbde84a8608eaee` |
| test-20 | normal | 5020 | 10.77.21.0/24 | 9 | 0 | `f44b02964176e4acc343756199f9b6fb1c99b1c4e8423ff887b2f7a177d4a713` |
| test-21 | attack | 5021 | 10.77.22.0/24 | 16 | 6 | `0183daa479c46951d5a0649175d14d34dd2289e31296e62e5a65ee874b60bd1c` |
| test-22 | normal | 5022 | 10.77.23.0/24 | 10 | 0 | `a0384ad1e65f582bec0228067e613f51231d5cfc2bc32fd6388b8ccce9f8114f` |
| test-23 | attack | 5023 | 10.77.24.0/24 | 15 | 6 | `1d1f1da7b142a98cb67e39d618e2a2705e68e783e0b4190e0df3e548682df540` |
