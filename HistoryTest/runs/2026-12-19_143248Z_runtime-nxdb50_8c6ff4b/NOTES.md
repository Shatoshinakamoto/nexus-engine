# Notes for 2026-12-19_143248Z_runtime-nxdb50_8c6ff4b

## 2026-12-19 14:38 UTC

NXDB-50 audit (thread Match catdb and .dbrt capabilities in NXDB): nexus-runtime lib + nxdb_model_families (12 families from the DBRT-NX-1 synthetic suite load from NXDB folders bit-identical to direct GGUF, .dbrt/.nexus round trips, GGUF export byte-identical) + nxdb_direct_load + direct_load. nexus-ollama --lib 192 passed separately. Real MoE measurement (examples/nxdb50_moe_reads.rs, Granite 3.1 1B-A400M Q8_0, cold page cache): load path nxdb-direct 0.09 s, logits bit-identical, 1 token = 328 MB of 1,283 MB expert bytes resident (ideal 321 MB; 443 MB before MADV_RANDOM), 8 tokens 810 MB; dense 137 MB. Model file not committed.
