/// A tiny listing-only check: prints every wgpu adapter this machine sees,
/// without creating a device (MDC-SR-1). Used to confirm the owner PC
/// actually has a hardware GPU before a GPU test is permitted.
// Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
fn main() {
    let kind = nexus_gpu_backends::BackendKind::Wgpu;
    match nexus_gpu_backends::list_devices(kind) {
        Ok(d) => {
            if d.is_empty() {
                println!("no wgpu adapters visible on this machine");
            } else {
                for i in &d {
                    println!(
                        "{:?} index={} name={} api={} type={} hardware={}",
                        i.backend, i.index, i.name, i.api, i.device_type, i.hardware
                    );
                }
            }
        }
        Err(e) => println!("listing failed: {e}"),
    }
}
