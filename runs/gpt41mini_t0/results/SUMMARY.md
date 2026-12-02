# Run summary: gpt-4.1-mini

## What was run

- Functions: 500 (250 vulnerable/fixed pairs from PrimeVul)
- Conditions: A, B, C, D, Bp, Cs
- Runs per condition: 1 (temperature 0.0, seed 1234)
- Model calls completed: 3000 of 3000
- Unreadable answers: 0 (0.0%); failed calls: 0
- Tokens: 4,538,523 in, 232,920 out; cost $2.17

## Results

Chance level: accuracy 0.5, MCC 0. Pair-correct = both the vulnerable and the fixed version judged correctly (the strictest measure).

| Condition | Accuracy | MCC [95% CI] | Recall | False-pos. rate | Pair-correct |
|---|---|---|---|---|---|
| A  code only | 0.532 | 0.065 [0.016, 0.114] | 0.464 | 0.400 | 0.112 |
| B  + context | 0.526 | 0.055 [0.013, 0.103] | 0.364 | 0.312 | 0.088 |
| C  + analyser findings | 0.544 | 0.099 [0.051, 0.146] | 0.316 | 0.228 | 0.108 |
| D  + both | 0.516 | 0.037 [-0.009, 0.089] | 0.268 | 0.236 | 0.076 |
| Bp placebo context (control) | 0.524 | 0.054 [0.000, 0.103] | 0.300 | 0.252 | 0.092 |
| Cs shuffled findings (control) | 0.528 | 0.068 [0.009, 0.128] | 0.248 | 0.192 | 0.108 |

## Tests (McNemar, Holm-corrected)

| Comparison | Accuracy change [95% CI] | p | Pair-correct change | p |
|---|---|---|---|---|
| B vs A | -0.006 [-0.030, +0.022] | 1.000 | -0.024 | 0.939 |
| C vs A | +0.012 [-0.014, +0.040] | 1.000 | -0.004 | 1.000 |
| D vs A | -0.016 [-0.046, +0.014] | 1.000 | -0.036 | 0.939 |
| D vs B | -0.010 [-0.036, +0.016] | 1.000 | -0.012 | 1.000 |
| D vs C | -0.028 [-0.054, -0.002] | 0.435 | -0.032 | 0.939 |
| B vs Bp | +0.002 [-0.020, +0.026] | 1.000 | -0.004 | 1.000 |
| C vs Cs | +0.016 [-0.008, +0.038] | 0.716 | +0.000 | 1.000 |

Interaction (are context and findings complementary?): -0.022 [-0.060, +0.012], p = 0.232.

## Does the model follow the analysers? (condition C)

- No findings shown (266 functions): called vulnerable 0.24 of vulnerable and 0.17 of fixed functions.
- Findings shown (234 functions): called vulnerable 0.40 of vulnerable and 0.29 of fixed functions.
- Similar numbers for vulnerable and fixed mean the decision follows whether tools reported anything, not the code.

Full details: `results\report.md` in the run folder.
