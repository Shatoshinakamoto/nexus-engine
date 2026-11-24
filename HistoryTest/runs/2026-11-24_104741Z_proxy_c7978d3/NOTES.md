# Notes for 2026-11-24_104741Z_proxy_c7978d3

## 2026-11-24 10:48 UTC

Analysis: a real fault in c7978d3, caught by events::tests::slots_are_capped. take_slot used take_below(..).then_some(SubscriberSlot), which builds the slot even when it is refused; dropping it ran SubscriberSlot's Drop and lowered a count it never raised, so a refused viewer freed someone else's slot and the cap could be exceeded. Fixed by building the slot lazily (then(|| SubscriberSlot)) with a comment; never released (the branch was not pushed with the fault). Rerun recorded separately.
