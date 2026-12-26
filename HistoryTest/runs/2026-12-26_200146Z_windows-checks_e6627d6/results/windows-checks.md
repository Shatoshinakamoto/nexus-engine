# Windows checks W-1 to W-18, build e6627d6aa, 2026-12-26

Written down from the written report of the PC run. The full logs stay on the PC and are not in this folder.

| Id | Result | Detail |
|---|---|---|
| W-1 | FAIL, then repaired | On a drive where other accounts may change files, four tests fail: `ide_choice::tests::open_is_offered_only_for_a_found_chosen_ide_without_admin_rights`, `ide_program::tests::windows::a_held_file_cannot_be_replaced_and_other_places_are_refused`, `fqk_ide_start` and `settings_bundle::tests::hidden_values_never_replace_yours`. In a folder that only one account can write to, all but the last pass. The last one used a folder name that is not absolute on Windows. All four tests are repaired in the change that adds this record; the repeat on Windows is open |
| W-2 | PASS | Advert test of the sandbox: 0 of 10 runs failed |
| W-3 | PASS | Two runs: every line but "own folder" is refused, also "a file of the run before" |
| W-4, W-5 | PASS | |
| W-6 | PASS | The named key files list only the current user |
| W-7 | PASS | The named key files list only the current user. The training was started by command, not as a LoRA job through the API |
| W-8, W-9 | PASS | |
| W-10 | PASS | 400 after 0.01 s. No packet capture (needs administrator rights); netstat showed no connection to port 445 |
| W-11 | PASS | The tool needs a recorded review first; without one the answer is `tool-not-reviewed` |
| W-12 to W-16 | PASS | |
| W-17 | PASS | With zero retention 23.8 to 25.6 s to the first word, both times, and no folder; without it 25.3 s, then 1.2 to 1.4 s |
| W-18 | NOT RUN | The check must be approved by a person in the window, by design. It moved to the checks in the window |
