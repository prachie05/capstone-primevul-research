# Results (test split)

500 functions (250 vulnerable/patched pairs), conditions A, B, C, D, Bp, Cs, majority vote over all runs. Invalid-answer policy: `negative`. CIs: 2000 pair-clustered bootstrap resamples.

## Coverage of the added information

```
{
  "samples": 500,
  "fetch_status": {
    "ok": 398,
    "version-mismatch": 4,
    "no-file": 66,
    "no-commit": 32
  },
  "context_status": {
    "ok": 335,
    "empty": 63,
    "no-source": 102
  },
  "with_context": 335,
  "with_findings": 234,
  "with_findings_vulnerable": 118,
  "with_findings_patched": 116,
  "analysis_scope": {
    "function": 275,
    "file": 225
  },
  "mean_context_tokens": 408.1,
  "tools": {
    "cppcheck": "Cppcheck 2.13.0",
    "flawfinder": "2.0.20",
    "semgrep": "1.184.0"
  },
  "context_backend": "tree-sitter"
}
```

## Classification

| condition | accuracy | precision | recall | f1 | mcc | fpr | fnr | auc_confidence |
|---|---|---|---|---|---|---|---|---|
| A code only | 0.516 | 0.511 | 0.724 | 0.599 | 0.035 | 0.692 | 0.276 | 0.517 |
| B +context | 0.526 | 0.520 | 0.676 | 0.588 | 0.055 | 0.624 | 0.324 | 0.501 |
| C +evidence | 0.556 | 0.556 | 0.552 | 0.554 | 0.112 | 0.440 | 0.448 | 0.552 |
| D +both | 0.532 | 0.534 | 0.504 | 0.519 | 0.064 | 0.440 | 0.496 | 0.493 |
| Bp placebo ctx | 0.522 | 0.518 | 0.640 | 0.572 | 0.045 | 0.596 | 0.360 | 0.513 |
| Cs shuffled ev. | 0.528 | 0.528 | 0.528 | 0.528 | 0.056 | 0.472 | 0.472 | 0.517 |

95% CIs (pair bootstrap):

| condition | accuracy_ci_low | accuracy_ci_high | f1_ci_low | f1_ci_high | mcc_ci_low | mcc_ci_high |
|---|---|---|---|---|---|---|
| A code only | 0.494 | 0.538 | 0.574 | 0.623 | -0.013 | 0.085 |
| B +context | 0.502 | 0.550 | 0.558 | 0.614 | 0.004 | 0.104 |
| C +evidence | 0.532 | 0.582 | 0.517 | 0.588 | 0.064 | 0.164 |
| D +both | 0.506 | 0.556 | 0.477 | 0.555 | 0.012 | 0.112 |
| Bp placebo ctx | 0.498 | 0.546 | 0.540 | 0.600 | -0.004 | 0.094 |
| Cs shuffled ev. | 0.502 | 0.554 | 0.490 | 0.564 | 0.004 | 0.108 |

## Pair-wise (PrimeVul) metrics

P-C: both versions right. P-V: both called vulnerable. P-B: both called benign. P-R: reversed.

| condition | P-C | P-V | P-B | P-R |
|---|---|---|---|---|
| A code only | 0.080 | 0.644 | 0.228 | 0.048 |
| B +context | 0.100 | 0.576 | 0.276 | 0.048 |
| C +evidence | 0.144 | 0.408 | 0.416 | 0.032 |
| D +both | 0.112 | 0.392 | 0.448 | 0.048 |
| Bp placebo ctx | 0.092 | 0.548 | 0.312 | 0.048 |
| Cs shuffled ev. | 0.112 | 0.416 | 0.416 | 0.056 |

## Statistical tests (accuracy on majority predictions)

McNemar exact test; Holm correction within each family of comparisons. `acc_diff` = treatment minus reference, with 95% pair-bootstrap CI.

**main**

| comparison | acc_diff | ci_low | ci_high | treatment_only_correct | reference_only_correct | p_mcnemar | p_mcnemar_holm | pc_diff | p_mcnemar_pair_correct_holm |
|---|---|---|---|---|---|---|---|---|---|
| B vs A | 0.0100 | -0.0140 | 0.0360 | 32.0000 | 27.0000 | 0.6029 | 1.0000 | 0.0200 | 0.8613 |
| C vs A | 0.0400 | 0.0119 | 0.0680 | 69.0000 | 49.0000 | 0.0798 | 0.3992 | 0.0640 | 0.0350 |
| D vs A | 0.0160 | -0.0140 | 0.0440 | 70.0000 | 62.0000 | 0.5425 | 1.0000 | 0.0320 | 0.8613 |
| D vs B | 0.0060 | -0.0240 | 0.0360 | 54.0000 | 51.0000 | 0.8454 | 1.0000 | 0.0120 | 0.8613 |
| D vs C | -0.0240 | -0.0540 | 0.0060 | 28.0000 | 40.0000 | 0.1818 | 0.7272 | -0.0320 | 0.8613 |

**controls**

| comparison | acc_diff | ci_low | ci_high | treatment_only_correct | reference_only_correct | p_mcnemar | p_mcnemar_holm | pc_diff | p_mcnemar_pair_correct_holm |
|---|---|---|---|---|---|---|---|---|---|
| B vs Bp | 0.0040 | -0.0200 | 0.0300 | 23.0000 | 21.0000 | 0.8804 | 0.8804 | 0.0080 | 0.8145 |
| C vs Cs | 0.0280 | 0.0060 | 0.0520 | 32.0000 | 18.0000 | 0.0649 | 0.1298 | 0.0320 | 0.3032 |

**Interaction (complementarity, RQ4)**

- (D − C) − (B − A) = -0.0340 [-0.0740, +0.0040], bootstrap p = 0.1000. (D - C) - (B - A) in accuracy: > 0 means context helps more when evidence is present (synergy); < 0 means the two overlap (redundancy).
- D − best single source = -0.0240 [-0.0540, +0.0060]

## Static analysers alone (same functions)

|  | accuracy | precision | recall | f1 | mcc | P-C | P-V | P-B |
|---|---|---|---|---|---|---|---|---|
| cppcheck (any finding) | 0.496 | 0.495 | 0.372 | 0.425 | -0.008 | 0.016 | 0.356 | 0.604 |
| flawfinder (any finding) | 0.506 | 0.514 | 0.216 | 0.304 | 0.015 | 0.012 | 0.204 | 0.784 |
| union (any finding) | 0.504 | 0.504 | 0.472 | 0.488 | 0.008 | 0.024 | 0.448 | 0.512 |
| union (medium+ severity) | 0.506 | 0.515 | 0.212 | 0.300 | 0.015 | 0.012 | 0.200 | 0.788 |
| majority of tools | 0.498 | 0.492 | 0.116 | 0.188 | -0.006 | 0.004 | 0.112 | 0.876 |

## CWE identification and line localisation

Shares are over all vulnerable functions with a known CWE / with deleted-or-modified fix lines; a missed detection counts as a miss. `_detected` columns are conditional on detection.

| condition | cwe_n | cwe_exact | cwe_family | cwe_exact_detected | lines_n | hit_top1 | hit_top3 | hit_any | line_recall | mean_distance_when_predicted |
|---|---|---|---|---|---|---|---|---|---|---|
| A code only | 250.000 | 0.068 | 0.248 | 0.094 | 155.000 | 0.148 | 0.213 | 0.213 | 0.157 | 17.051 |
| B +context | 250.000 | 0.064 | 0.244 | 0.095 | 155.000 | 0.148 | 0.187 | 0.200 | 0.140 | 17.892 |
| C +evidence | 250.000 | 0.064 | 0.216 | 0.116 | 155.000 | 0.142 | 0.194 | 0.200 | 0.163 | 14.660 |
| D +both | 250.000 | 0.064 | 0.200 | 0.127 | 155.000 | 0.129 | 0.161 | 0.174 | 0.126 | 14.759 |
| Bp placebo ctx | 250.000 | 0.052 | 0.228 | 0.081 | 155.000 | 0.123 | 0.174 | 0.181 | 0.126 | 12.981 |
| Cs shuffled ev. | 250.000 | 0.056 | 0.220 | 0.106 | 155.000 | 0.148 | 0.219 | 0.226 | 0.175 | 12.446 |

## Reliability and efficiency

| condition | consistency_label | consistency_cwe | consistency_lines | acc_run_mean | acc_run_sd | invalid_rate | api_error_rate |
|---|---|---|---|---|---|---|---|
| A code only | 1.000 | 1.000 | 1.000 | 0.516 | 0.000 | 0.000 | 0.000 |
| B +context | 1.000 | 1.000 | 1.000 | 0.526 | 0.000 | 0.000 | 0.000 |
| C +evidence | 1.000 | 1.000 | 1.000 | 0.556 | 0.000 | 0.000 | 0.000 |
| D +both | 1.000 | 1.000 | 1.000 | 0.532 | 0.000 | 0.000 | 0.000 |
| Bp placebo ctx | 1.000 | 1.000 | 1.000 | 0.522 | 0.000 | 0.000 | 0.000 |
| Cs shuffled ev. | 1.000 | 1.000 | 1.000 | 0.528 | 0.000 | 0.000 | 0.000 |

| condition | input_tokens_mean | output_tokens_mean | context_tokens_mean | evidence_items_mean | latency_s_mean | cost_usd_total | context_shrunk_rate |
|---|---|---|---|---|---|---|---|
| A code only | 1202.14 | 91.62 | 0.00 | 0.00 | 1.65 | 1.57 | 0.00 |
| B +context | 1732.85 | 94.79 | 408.13 | 0.00 | 1.51 | 2.11 | 0.00 |
| C +evidence | 1310.63 | 87.94 | 0.00 | 1.26 | 1.48 | 1.66 | 0.00 |
| D +both | 1841.34 | 89.66 | 408.13 | 1.26 | 1.46 | 2.20 | 0.00 |
| Bp placebo ctx | 1679.35 | 93.62 | 376.22 | 0.00 | 1.49 | 2.05 | 0.00 |
| Cs shuffled ev. | 1310.74 | 89.37 | 0.00 | 1.26 | 1.47 | 1.67 | 0.00 |

## Subgroups

See `subgroups.csv` (has_context, has_findings, CWE family).

Accuracy by whether the analysers reported anything for the function:

| has_findings | A | B | Bp | C | Cs | D |
|---|---|---|---|---|---|---|
| False | 0.508 | 0.523 | 0.526 | 0.545 | 0.526 | 0.530 |
| True | 0.526 | 0.530 | 0.517 | 0.568 | 0.530 | 0.534 |

## Figures

![classification.png](figures/classification.png)
![confusion_matrices.png](figures/confusion_matrices.png)
![consistency.png](figures/consistency.png)
![cwe_and_lines.png](figures/cwe_and_lines.png)
![cwe_family_pair_correct.png](figures/cwe_family_pair_correct.png)
![llm_vs_static_analysis.png](figures/llm_vs_static_analysis.png)
![roc.png](figures/roc.png)
![tokens_vs_f1.png](figures/tokens_vs_f1.png)
