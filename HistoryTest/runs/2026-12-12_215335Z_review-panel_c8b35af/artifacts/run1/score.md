| size | arm | found | exact line | wrong line | false alarms | unparsed / missing | vs one read (found, 95% CI) | vs one read (false alarms, 95% CI) |
|---|---|---|---|---|---|---|---|---|
| small | a_one_read | 22/40 (55.0%) | 7 | 18 | 40/40 (100.0%) | 0 / 0 |  | |
| small | b_panel | 21/40 (52.5%) | 8 | 19 | 40/40 (100.0%) | 0 / 0 | -2.5 (-12.5..+5.0) | +0.0 (+0.0..+0.0) |
| small | c_panel_second_model | 0/40 (0.0%) | 0 | 0 | 0/40 (0.0%) | 80 / 0 | -55.0 (-70.0..-40.0) | -100.0 (-100.0..-100.0) |
| small | pass: correctness | 21/40 (52.5%) | 8 | 19 | 40/40 (100.0%) | 0 / 0 |  | |
| small | pass: edge_cases | 17/40 (42.5%) | 6 | 23 | 40/40 (100.0%) | 0 / 0 |  | |
| small | pass: data_flow | 23/40 (57.5%) | 8 | 17 | 40/40 (100.0%) | 0 / 0 |  | |
| large | a_one_read | 8/40 (20.0%) | 7 | 1 | 0/40 (0.0%) | 3 / 0 |  | |
| large | b_panel | 4/40 (10.0%) | 3 | 0 | 0/40 (0.0%) | 5 / 0 | -10.0 (-22.5..+0.0) | +0.0 (+0.0..+0.0) |
| large | c_panel_second_model | 0/40 (0.0%) | 0 | 0 | 0/40 (0.0%) | 80 / 0 | -20.0 (-32.5..-7.5) | +0.0 (+0.0..+0.0) |
| large | pass: correctness | 4/40 (10.0%) | 3 | 0 | 0/40 (0.0%) | 3 / 0 |  | |
| large | pass: edge_cases | 2/40 (5.0%) | 1 | 0 | 0/40 (0.0%) | 3 / 0 |  | |
| large | pass: data_flow | 9/40 (22.5%) | 8 | 1 | 0/40 (0.0%) | 3 / 0 |  | |

Chance floor (small): naming a random code line finds 35.3% of mutants.
Chance floor (large): naming a random code line finds 35.3% of mutants.
Gate (both sizes): panel False, panel + second model False
