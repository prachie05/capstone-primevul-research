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
| A code only | 0.532 | 0.537 | 0.464 | 0.498 | 0.065 | 0.400 | 0.536 | 0.490 |
| B +context | 0.526 | 0.538 | 0.364 | 0.434 | 0.055 | 0.312 | 0.636 | 0.476 |
| C +evidence | 0.544 | 0.581 | 0.316 | 0.409 | 0.099 | 0.228 | 0.684 | 0.521 |
| D +both | 0.516 | 0.532 | 0.268 | 0.356 | 0.037 | 0.236 | 0.732 | 0.500 |
| Bp placebo ctx | 0.524 | 0.543 | 0.300 | 0.387 | 0.054 | 0.252 | 0.700 | 0.505 |
| Cs shuffled ev. | 0.528 | 0.564 | 0.248 | 0.344 | 0.068 | 0.192 | 0.752 | 0.465 |

95% CIs (pair bootstrap):

| condition | accuracy_ci_low | accuracy_ci_high | f1_ci_low | f1_ci_high | mcc_ci_low | mcc_ci_high |
|---|---|---|---|---|---|---|
| A code only | 0.508 | 0.556 | 0.457 | 0.537 | 0.016 | 0.114 |
| B +context | 0.506 | 0.548 | 0.387 | 0.477 | 0.013 | 0.103 |
| C +evidence | 0.522 | 0.566 | 0.355 | 0.458 | 0.051 | 0.146 |
| D +both | 0.496 | 0.538 | 0.303 | 0.408 | -0.009 | 0.089 |
| Bp placebo ctx | 0.500 | 0.546 | 0.335 | 0.434 | 0.000 | 0.103 |
| Cs shuffled ev. | 0.504 | 0.554 | 0.283 | 0.400 | 0.009 | 0.128 |

## Pair-wise (PrimeVul) metrics

P-C: both versions right. P-V: both called vulnerable. P-B: both called benign. P-R: reversed.

| condition | P-C | P-V | P-B | P-R |
|---|---|---|---|---|
| A code only | 0.112 | 0.352 | 0.488 | 0.048 |
| B +context | 0.088 | 0.276 | 0.600 | 0.036 |
| C +evidence | 0.108 | 0.208 | 0.664 | 0.020 |
| D +both | 0.076 | 0.192 | 0.688 | 0.044 |
| Bp placebo ctx | 0.092 | 0.208 | 0.656 | 0.044 |
| Cs shuffled ev. | 0.108 | 0.140 | 0.700 | 0.052 |

## Statistical tests (accuracy on majority predictions)

McNemar exact test; Holm correction within each family of comparisons. `acc_diff` = treatment minus reference, with 95% pair-bootstrap CI.

**main**

| comparison | acc_diff | ci_low | ci_high | treatment_only_correct | reference_only_correct | p_mcnemar | p_mcnemar_holm | pc_diff | p_mcnemar_pair_correct_holm |
|---|---|---|---|---|---|---|---|---|---|
| B vs A | -0.0060 | -0.0300 | 0.0220 | 34.0000 | 37.0000 | 0.8126 | 1.0000 | -0.0240 | 0.9387 |
| C vs A | 0.0120 | -0.0140 | 0.0400 | 57.0000 | 51.0000 | 0.6306 | 1.0000 | -0.0040 | 1.0000 |
| D vs A | -0.0160 | -0.0460 | 0.0140 | 58.0000 | 66.0000 | 0.5298 | 1.0000 | -0.0360 | 0.9387 |
| D vs B | -0.0100 | -0.0360 | 0.0160 | 42.0000 | 47.0000 | 0.6718 | 1.0000 | -0.0120 | 1.0000 |
| D vs C | -0.0280 | -0.0540 | -0.0020 | 22.0000 | 36.0000 | 0.0869 | 0.4347 | -0.0320 | 0.9387 |

**controls**

| comparison | acc_diff | ci_low | ci_high | treatment_only_correct | reference_only_correct | p_mcnemar | p_mcnemar_holm | pc_diff | p_mcnemar_pair_correct_holm |
|---|---|---|---|---|---|---|---|---|---|
| B vs Bp | 0.0020 | -0.0200 | 0.0260 | 26.0000 | 25.0000 | 1.0000 | 1.0000 | -0.0040 | 1.0000 |
| C vs Cs | 0.0160 | -0.0080 | 0.0380 | 33.0000 | 25.0000 | 0.3581 | 0.7163 | 0.0000 | 1.0000 |

**Interaction (complementarity, RQ4)**

- (D − C) − (B − A) = -0.0220 [-0.0600, +0.0120], bootstrap p = 0.2320. (D - C) - (B - A) in accuracy: > 0 means context helps more when evidence is present (synergy); < 0 means the two overlap (redundancy).
- D − best single source = -0.0280 [-0.0540, -0.0040]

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
| A code only | 250.000 | 0.068 | 0.180 | 0.147 | 155.000 | 0.129 | 0.200 | 0.232 | 0.183 | 14.675 |
| B +context | 250.000 | 0.064 | 0.156 | 0.176 | 155.000 | 0.097 | 0.148 | 0.174 | 0.127 | 16.515 |
| C +evidence | 250.000 | 0.036 | 0.120 | 0.114 | 155.000 | 0.110 | 0.148 | 0.155 | 0.120 | 13.800 |
| D +both | 250.000 | 0.032 | 0.100 | 0.119 | 155.000 | 0.071 | 0.110 | 0.135 | 0.104 | 17.600 |
| Bp placebo ctx | 250.000 | 0.040 | 0.112 | 0.133 | 155.000 | 0.084 | 0.129 | 0.161 | 0.111 | 17.983 |
| Cs shuffled ev. | 250.000 | 0.032 | 0.104 | 0.129 | 155.000 | 0.097 | 0.148 | 0.155 | 0.114 | 11.792 |

## Reliability and efficiency

| condition | consistency_label | consistency_cwe | consistency_lines | acc_run_mean | acc_run_sd | invalid_rate | api_error_rate |
|---|---|---|---|---|---|---|---|
| A code only | 1.000 | 1.000 | 1.000 | 0.532 | 0.000 | 0.000 | 0.000 |
| B +context | 1.000 | 1.000 | 1.000 | 0.526 | 0.000 | 0.000 | 0.000 |
| C +evidence | 1.000 | 1.000 | 1.000 | 0.544 | 0.000 | 0.000 | 0.000 |
| D +both | 1.000 | 1.000 | 1.000 | 0.516 | 0.000 | 0.000 | 0.000 |
| Bp placebo ctx | 1.000 | 1.000 | 1.000 | 0.524 | 0.000 | 0.000 | 0.000 |
| Cs shuffled ev. | 1.000 | 1.000 | 1.000 | 0.528 | 0.000 | 0.000 | 0.000 |

| condition | input_tokens_mean | output_tokens_mean | context_tokens_mean | evidence_items_mean | latency_s_mean | cost_usd_total | context_shrunk_rate |
|---|---|---|---|---|---|---|---|
| A code only | 1202.14 | 79.52 | 0.00 | 0.00 | 1.84 | 0.30 | 0.00 |
| B +context | 1732.85 | 78.16 | 408.13 | 0.00 | 1.77 | 0.41 | 0.00 |
| C +evidence | 1310.63 | 78.08 | 0.00 | 1.26 | 2.04 | 0.32 | 0.00 |
| D +both | 1841.34 | 77.35 | 408.13 | 1.26 | 2.27 | 0.43 | 0.00 |
| Bp placebo ctx | 1679.35 | 76.31 | 376.22 | 0.00 | 1.74 | 0.40 | 0.00 |
| Cs shuffled ev. | 1310.74 | 76.43 | 0.00 | 1.26 | 2.00 | 0.32 | 0.00 |

## Subgroups

See `subgroups.csv` (has_context, has_findings, CWE family).

Accuracy by whether the analysers reported anything for the function:

| has_findings | A | B | Bp | C | Cs | D |
|---|---|---|---|---|---|---|
| False | 0.526 | 0.530 | 0.526 | 0.538 | 0.523 | 0.515 |
| True | 0.538 | 0.521 | 0.521 | 0.551 | 0.534 | 0.517 |

## Figures

![classification.png](figures/classification.png)
![confusion_matrices.png](figures/confusion_matrices.png)
![consistency.png](figures/consistency.png)
![cwe_and_lines.png](figures/cwe_and_lines.png)
![cwe_family_pair_correct.png](figures/cwe_family_pair_correct.png)
![llm_vs_static_analysis.png](figures/llm_vs_static_analysis.png)
![roc.png](figures/roc.png)
![tokens_vs_f1.png](figures/tokens_vs_f1.png)
