#!/usr/bin/env python3
"""
@file stack_up.py
@description Starts the real stack (runtime + MCP gateway with the reference filesystem and memory
             servers + proxy) on loopback ports and prints the URLs, so other test threads (desktop
             chat tests) can use a working gateway. Stops on SIGINT/SIGTERM and cleans up.
@security  SECURITY: loopback only; the random gateway token is printed to stderr only when
          --print-token is given (CWE-532); filesystem server is limited to one scratch folder (CWE-22).
Usage: NEXUS_REF_MCP=<dir with the reference servers> python3 tests/e2e/real_w4/stack_up.py [--model smollm2|tiny]
"""
import argparse, signal, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture import Stack, reference_servers  # noqa: E402

MODELS = {"smollm2": ("smollm2-135m-instruct/model.safetensors", "smollm2-q8", "q8_0"),
          "tiny": ("tiny-llama-260k/stories260K.gguf", "stories260k", "f16")}

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", choices=sorted(MODELS), default="smollm2")
    ap.add_argument("--print-token", action="store_true")
    a = ap.parse_args()
    import tempfile
    root = Path(tempfile.mkdtemp(prefix="nexus-w4-fs-"))
    (root / "hello.txt").write_text("hello from the reference filesystem server\n")
    policies = {"fs:read_file": "readonly", "fs:list_directory": "readonly", "fs:write_file": "write",
                "mem:read_graph": "readonly", "mem:create_entities": "write"}
    st = Stack([MODELS[a.model]], mcp_servers=reference_servers(root), tool_policies=policies,
               allow_write=["fs:write_file", "mem:create_entities"], env={"NEXUS_UPSTREAM_TIMEOUT_SECS": "600"})
    print(f"runtime {st.runtime_url}\ngateway {st.gateway_url}\nproxy   {st.proxy_url}\nfs root {root}\nmodel   {MODELS[a.model][1]}", flush=True)
    if a.print_token:
        print(f"token   {st.gateway_token}", file=sys.stderr)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    while not stop:
        time.sleep(0.5)
    st.stop()
    return 0

if __name__ == "__main__":
    sys.exit(main())
