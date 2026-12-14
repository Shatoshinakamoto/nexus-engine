# Notes for 2026-12-12_122815Z_fast-anything-vendor_102b0e5

## 2026-12-12 12:31 UTC

2026-12-12 analysis: the plugin-manifest failure (marketplaces_list_the_plugin) was caused by this run's sync excluding upstream .agents/; the exclusion was reverted and .agents/plugins/marketplace.json is now vendored. The 2 Java failures (nan_and_infinity_travel_tagged, the_recorder_adds_edge_cases) are environmental: upstream requires Java 22+ (README 'Java 22+', multi-file source launch JEP 458) and this container has OpenJDK 21.0.13, where 'java Check.java' cannot see the sibling FastAnythingRec.java. See the follow-up run for the corrected tree.
