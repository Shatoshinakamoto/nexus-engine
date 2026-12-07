# Notes for 2026-12-07_234237Z_qa03-conformance_b435a91

## 2026-12-07 23:44 UTC

Model digests: qwen-coder-0.5b = Qwen/Qwen2.5-Coder-0.5B-Instruct-GGUF rev ebb2015119c9 qwen2.5-coder-0.5b-instruct-q8_0.gguf sha256 e1a77721fa97d412f121878223eec81fb4ae6f271e18f922d746711f67b344d1 (Apache-2.0), compiled with nexus-ollama compile --policy q8_0. Cross-check before the run: llama.cpp b13055 llama-completion on the same GGUF with the raw FIM prompt gives 19 prompt tokens (151659/151661/151660 control ids) and the same greedy text 'return a + b\n\nprint(add(5, 7))  # Output' as NEXUS. On Qwen2.5-0.5B-Instruct (not a coder model) both engines restart the snippet instead of infilling, identical output, so --fim-model was added. Earlier FIM check accepted any text containing 'return'; it now requires the infill (text before the first blank line) to start with 'return' and not restart the prefix.
