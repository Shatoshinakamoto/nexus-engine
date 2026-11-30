# Notes for 2026-11-30_085821Z_runtime-training_b6618ce

## 2026-11-30 09:00 UTC

Real finding, kept as a fail: training on the new fact alone (12 steps, lr 1e-3) taught the fact but overwrote unrelated knowledge (France -> 'a blue otter named ...'). Fix in the next run: replay rows (the base model's own greedy answers to unrelated questions) are mixed into the training data and the learning rate is halved; the France question stays held out.
