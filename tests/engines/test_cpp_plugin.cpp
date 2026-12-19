#include "../../include/nexus_kernels.h"
#include <cassert>
#include <cmath>
#include <cstdio>

extern "C" int32_t nexus_kernel_plugin_init(nexus_kernel_plugin_t *out);

int main() {
    nexus_kernel_plugin_t plugin{};
    assert(nexus_kernel_plugin_init(&plugin) == 0);
    assert(plugin.abi_version() == NEXUS_KERNELS_ABI_VERSION);

    nexus_kernel_caps_t caps{};
    assert(plugin.query_caps(&caps) == 0);
    assert(caps.abi_version == NEXUS_KERNELS_ABI_VERSION);

    void *buf = nullptr;
    assert(plugin.alloc_buffer(64, &buf) == 0 && buf != nullptr);
    plugin.free_buffer(buf);

    const float w[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    const float x[2] = {0.5f, 1.5f};
    float y[2] = {0.0f, 0.0f};
    assert(plugin.matvec(NEXUS_DTYPE_F32, w, x, y, 2, 2, 500) == 0);
    assert(std::fabs(y[0] - 3.5f) < 1e-6f);
    assert(std::fabs(y[1] - 7.5f) < 1e-6f);
    assert(plugin.sync_deadline(500) == 0);
    std::printf("ALR-6 C++ plugin test PASSED\n");
    return 0;
}
