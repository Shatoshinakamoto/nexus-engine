/*
 * File: crates/nexus-audit/tests/data/null_write.c
 * Purpose: test program for the kernel laboratory: writes 16 bytes to /dev/null, which walks the code that the two
 *          test patches change. It succeeds with both; only the kernel's memory checker sees the fault of patch-bad.
 * Security: runs only inside the laboratory's virtual machine (NIST SC-39). The planted fault is CWE-787.
 */
#include <fcntl.h>
#include <unistd.h>

int main(void)
{
	char b[16] = { 0 };
	int f = open("/dev/null", O_WRONLY);

	return f < 0 || write(f, b, sizeof(b)) != sizeof(b);
}
