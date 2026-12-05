# Notes for 2026-12-05_143145Z_swarm_6d9c684

## 2026-12-05 14:41 UTC

Speed: both fetches run at about 2.3 MiB/s because the seeder's default upload cap is 20,000 kbit/s (max_upload_kbps, SliceServer token bucket), not because of the relay; the relay added about 6% time. relay_bytes_forwarded > file size because it carries both directions plus TLS and framing overhead. Model: Qwen/Qwen3-0.6B-GGUF Qwen3-0.6B-Q8_0.gguf, 639,446,688 bytes, sha256 9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031 (not committed). An identical earlier run (not archived, same commit content) also passed: 254.9 s direct, 270.3 s relay.
