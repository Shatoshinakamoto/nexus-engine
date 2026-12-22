# Notes for 2026-12-22_102111Z_distil_b815739

## 2026-12-22 10:43 UTC

2026-12-22: cause found. The failing test opens the ledger many times in a row while the other tests of this file run beside it. Those load models, and the runtime then starts the helper program df to read the free disk space. A program that is being started holds a copy of every open file of its parent for an instant, the ledger lock included, so a lock that had just been released still looked taken and Store::open answered ledger_in_use. Not caused by the merge of main: the same test binary failed 9 times in 150 runs and 0 times in 60 runs with one test thread. Fix in crates/nexus-distil/src/ledger.rs: Store::open waits up to half a second for the lock. After the fix 0 of 200 runs failed; see the later runs of this area.
