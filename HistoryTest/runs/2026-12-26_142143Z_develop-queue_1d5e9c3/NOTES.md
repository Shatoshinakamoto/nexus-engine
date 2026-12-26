# Notes for 2026-12-26_142143Z_develop-queue_1d5e9c3

## 2026-12-26 14:25 UTC

Product fault, small: a listing asked for the merge queue runner's lock once; a program that another test was just starting held a copy of it for a moment, so an abandoned offer showed as testing. Fixed: the listing asks for 200 ms. The run stopped at this failure, so the later commands did not run.
