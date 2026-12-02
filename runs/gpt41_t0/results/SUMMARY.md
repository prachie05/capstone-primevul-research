# Run summary: gpt-4.1

## What was run

- Functions: 500 (250 vulnerable/fixed pairs from PrimeVul)
- Conditions: A, B, C, D, Bp, Cs
- Runs per condition: 1 (temperature 0.0, seed 1234)
- Model calls completed: 3000 of 3000
- Unreadable answers: 0 (0.0%); failed calls: 0
- Tokens: 4,538,523 in, 273,502 out; cost $11.25

## Results

Chance level: accuracy 0.5, MCC 0. Pair-correct = both the vulnerable and the fixed version judged correctly (the strictest measure).

| Condition | Accuracy | MCC [95% CI] | Recall | False-pos. rate | Pair-correct |
|---|---|---|---|---|---|
| A  code only | 0.516 | 0.035 [-0.013, 0.085] | 0.724 | 0.692 | 0.080 |
| B  + context | 0.526 | 0.055 [0.004, 0.104] | 0.676 | 0.624 | 0.100 |
| C  + analyser findings | 0.556 | 0.112 [0.064, 0.164] | 0.552 | 0.440 | 0.144 |
| D  + both | 0.532 | 0.064 [0.012, 0.112] | 0.504 | 0.440 | 0.112 |
| Bp placebo context (control) | 0.522 | 0.045 [-0.004, 0.094] | 0.640 | 0.596 | 0.092 |
| Cs shuffled findings (control) | 0.528 | 0.056 [0.004, 0.108] | 0.528 | 0.472 | 0.112 |

## Tests (McNemar, Holm-corrected)

| Comparison | Accuracy change [95% CI] | p | Pair-correct change | p |
|---|---|---|---|---|
| B vs A | +0.010 [-0.014, +0.036] | 1.000 | +0.020 | 0.861 |
| C vs A | +0.040 [+0.012, +0.068] | 0.399 | +0.064 | 0.035 |
| D vs A | +0.016 [-0.014, +0.044] | 1.000 | +0.032 | 0.861 |
| D vs B | +0.006 [-0.024, +0.036] | 1.000 | +0.012 | 0.861 |
| D vs C | -0.024 [-0.054, +0.006] | 0.727 | -0.032 | 0.861 |
| B vs Bp | +0.004 [-0.020, +0.030] | 0.880 | +0.008 | 0.815 |
| C vs Cs | +0.028 [+0.006, +0.052] | 0.130 | +0.032 | 0.303 |

Interaction (are context and findings complementary?): -0.034 [-0.074, +0.004], p = 0.100.

## Does the model follow the analysers? (condition C)

- No findings shown (266 functions): called vulnerable 0.52 of vulnerable and 0.43 of fixed functions.
- Findings shown (234 functions): called vulnerable 0.59 of vulnerable and 0.46 of fixed functions.
- Similar numbers for vulnerable and fixed mean the decision follows whether tools reported anything, not the code.

Full details: `results\report.md` in the run folder.
