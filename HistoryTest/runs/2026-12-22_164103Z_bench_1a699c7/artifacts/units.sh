set -eu
cd /home/user/nexus-engine
cargo test --locked -p nexus-runtime --lib -- decide_escalate bench_pick decision
cargo test --locked -p nexus-runtime --bin nexus-runtime
python3 -I -m unittest discover -s tests -p "test_compare_escalation.py" -v
