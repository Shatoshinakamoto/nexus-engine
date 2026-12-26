# Notes for 2026-12-26_162242Z_runtime_f607789

## 2026-12-26 16:26 UTC

One test of nexus-share (model_licence_gate_csh22) failed once and passed in six runs right after, without a code change. Probable cause: its folder name is built from the process id, ids come back, and folders of older runs were still in the temporary folder (206 of this test). The helper now never takes a folder that exists. The runtime library itself passed completely in this run.
