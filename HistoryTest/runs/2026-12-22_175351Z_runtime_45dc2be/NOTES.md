# Notes for 2026-12-22_175351Z_runtime_45dc2be

## 2026-12-22 18:06 UTC

The library tests all passed (1,678). In the 29 test programs 8 tests failed, all with the code disk-floor: the runtime refuses to write a model when less than 16 GiB are free on the drive, and the cloud machine had 12 GiB free at that moment. After old build folders were deleted (19 GiB free), the five programs that hold these tests ran again in 2026-12-22_175732Z_runtime_45dc2be and passed completely.
