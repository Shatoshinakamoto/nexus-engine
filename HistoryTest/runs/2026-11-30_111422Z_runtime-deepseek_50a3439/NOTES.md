# Notes for 2026-11-30_111422Z_runtime-deepseek_50a3439

## 2026-11-30 11:24 UTC

Analysis: the 4 failures are all in native_backends.rs and are the disk guard working as designed: the training job refused with 'needs 4.00 GiB plus 10.00 GiB kept free, but only 10.09 GiB is free on the output drive', because this run's downloaded DeepSeek GGUF files (about 9.6 GB) had filled the cloud disk. cargo stopped after that test binary, so later binaries did not run (881 counted). Not a code regression. The two GGUF files were deleted (the converted .nexus files are kept) and the suite was run again; see the next runtime-deepseek run.
