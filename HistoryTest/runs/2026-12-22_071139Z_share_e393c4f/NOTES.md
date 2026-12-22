# Notes for 2026-12-22_071139Z_share_e393c4f

## 2026-12-22 07:11 UTC

Script /tmp/csh22/run20.sh: cargo test -p nexus-share --lib (ipfs tests); cargo test -p nexus-runtime --test share_ipfs_lab --include-ignored (lab: tampered CAR refused, honest gateway installs, HTML refused, pin token only to pinning service, Kubo import+provide, pointer-only never pinned; live: delegated-ipfs.dev routing found gateways, trustless-gateway.link answered 526, a routing-found gateway returned a CAR whose root block verified); runtime lib management tests. Live CAR from that gateway held only the root block (gateway behaviour); install would refuse an incomplete DAG.
