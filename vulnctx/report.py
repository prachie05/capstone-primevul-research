"""Tables, figures and the Markdown report written by the Evaluator."""
from __future__ import annotations

import json
import os
from typing import List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

# Validated categorical palette, fixed order: the colour follows the condition everywhere.
COLORS = {"A": "#2a78d6", "B": "#eb6834", "C": "#1baf7a", "D": "#eda100", "Bp": "#e87ba4", "Cs": "#6250d6"}
HATCH = {"A": "", "B": "//", "C": "\\\\", "D": "xx", "Bp": "..", "Cs": "oo"}   # secondary encoding
INK, INK2, MUTED, GRID, AXIS, SURFACE = "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7", "#fcfcfb"
BLUES = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"]


def _style():
    plt.rcParams.update({
        "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
        "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "xtick.color": MUTED, "ytick.color": MUTED,
        "text.color": INK, "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
        "font.size": 9, "axes.titlesize": 10, "axes.titleweight": "bold", "legend.frameon": False,
        "hatch.color": "#ffffff", "hatch.linewidth": 0.6,
    })


def md_table(df: pd.DataFrame, cols: List[str], fmt: str = "{:.3f}", index_name: str = "") -> str:
    head = "| " + " | ".join([index_name or df.index.name or ""] + cols) + " |"
    sep = "|" + "---|" * (len(cols) + 1)
    lines = [head, sep]
    for idx, row in df.iterrows():
        cells = []
        for c in cols:
            v = row.get(c, "")
            if isinstance(v, (float, np.floating)):
                cells.append("–" if np.isnan(v) else fmt.format(v))
            else:
                cells.append(str(v))
        lines.append("| " + " | ".join([str(idx)] + cells) + " |")
    return "\n".join(lines)


def _bars(ax, groups: List[str], conds: List[str], values, errs=None):
    """Grouped bars, one colour (+ hatch) per condition. Returns legend handles."""
    n = len(conds)
    width = 0.8 / n
    x = np.arange(len(groups))
    handles = []
    for j, c in enumerate(conds):
        xs = x + (j - (n - 1) / 2) * width
        vals = np.array([values(c, g) for g in groups], float)
        h = ax.bar(xs, np.nan_to_num(vals), width * 0.92, color=COLORS[c], hatch=HATCH[c],
                   edgecolor=SURFACE, linewidth=0.8)
        handles.append(h)
        if errs is not None:
            for xi, v, (lo, hi) in zip(xs, vals, [errs(c, g) for g in groups]):
                if not (np.isnan(lo) or np.isnan(hi) or np.isnan(v)):
                    ax.errorbar([xi], [v], yerr=[[max(v - lo, 0)], [max(hi - v, 0)]], fmt="none",
                                ecolor=INK2, elinewidth=0.8, capsize=2)
    ax.set_xticks(x, groups)
    ax.grid(axis="x", visible=False)
    return handles


def write_report(ev, summary: pd.DataFrame, stats: dict, baselines: pd.DataFrame,
                 subgroups: pd.DataFrame, majority: pd.DataFrame) -> None:
    _style()
    out, figs = ev.out, os.path.join(ev.out, "figures")
    conds = [c for c in stats["conditions"]]
    labels = {"A": "A code only", "B": "B +context", "C": "C +evidence", "D": "D +both",
              "Bp": "Bp placebo ctx", "Cs": "Cs shuffled ev."}

    # ---- ROC / AUC from the mean confidence (only if the model returned confidences)
    from sklearn.metrics import roc_auc_score, roc_curve
    auc = {}
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    for c in conds:
        mc = majority[majority["condition"] == c].dropna(subset=["confidence"])
        if len(mc) > 10 and mc["label"].nunique() == 2:
            auc[c] = roc_auc_score(mc["label"], mc["confidence"])
            fpr, tpr, _ = roc_curve(mc["label"], mc["confidence"])
            ax.plot(fpr, tpr, color=COLORS[c], lw=2, label=f"{labels[c]} (AUC {auc[c]:.2f})")
    ax.plot([0, 1], [0, 1], color=AXIS, lw=1, ls="--")
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title("ROC from model confidence")
    ax.legend(fontsize=7, loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(figs, "roc.png"), dpi=200)
    plt.close(fig)
    summary["auc_confidence"] = pd.Series(auc)

    # ---- Fig 1: classification metrics by condition, with 95% cluster-bootstrap CIs
    metrics = [("accuracy", "Accuracy"), ("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"),
               ("mcc", "MCC"), ("P-C", "Pair-correct")]
    fig, ax = plt.subplots(figsize=(7.2, 3.4))
    hs = _bars(ax, [m[1] for m in metrics], conds,
          lambda c, g: float(summary.loc[c, dict((b, a) for a, b in metrics)[g]]),
          lambda c, g: ((float(summary.loc[c, f"{dict((b, a) for a, b in metrics)[g]}_ci_low"]),
                         float(summary.loc[c, f"{dict((b, a) for a, b in metrics)[g]}_ci_high"]))
                        if dict((b, a) for a, b in metrics)[g] in ("accuracy", "f1", "mcc") else (np.nan, np.nan)))
    ax.set_ylim(min(0, float(pd.to_numeric(summary["mcc_ci_low"]).min()) - 0.05), 1)
    ax.axhline(0, color=AXIS, lw=0.8)
    ax.set_title("Detection performance by condition (error bars: 95% pair-bootstrap CI)")
    ax.legend(hs, [labels[c] for c in conds], ncol=min(6, len(conds)), fontsize=7, loc="upper center",
              bbox_to_anchor=(0.5, -0.1))
    fig.tight_layout()
    fig.savefig(os.path.join(figs, "classification.png"), dpi=200)
    plt.close(fig)

    # ---- Fig 2: confusion matrices
    fig, axes = plt.subplots(1, len(conds), figsize=(1.9 * len(conds), 2.2), squeeze=False)
    for ax, c in zip(axes[0], conds):
        mat = np.array([[summary.loc[c, "tn"], summary.loc[c, "fp"]], [summary.loc[c, "fn"], summary.loc[c, "tp"]]],
                       float)
        ax.imshow(mat, cmap=matplotlib.colors.LinearSegmentedColormap.from_list("b", BLUES), vmin=0,
                  vmax=mat.sum() / 2)
        for (i, j), v in np.ndenumerate(mat):
            ax.text(j, i, f"{int(v)}", ha="center", va="center",
                    color="#ffffff" if v > mat.sum() / 4 else INK, fontsize=9)
        ax.set_xticks([0, 1], ["benign", "vuln"])
        ax.set_yticks([0, 1], ["benign", "vuln"])
        ax.set_title(labels[c], fontsize=8)
        ax.grid(False)
        ax.set_xlabel("predicted", fontsize=7)
    axes[0][0].set_ylabel("actual", fontsize=7)
    fig.tight_layout()
    fig.savefig(os.path.join(figs, "confusion_matrices.png"), dpi=200)
    plt.close(fig)

    # ---- Fig 3: cost against F1
    fig, ax = plt.subplots(figsize=(4.6, 3.4))
    for c in conds:
        x, y = float(summary.loc[c, "input_tokens_mean"]), float(summary.loc[c, "f1"])
        ax.scatter([x], [y], s=60, color=COLORS[c], edgecolor=SURFACE, linewidth=2, zorder=3)
        ax.annotate(labels[c], (x, y), textcoords="offset points", xytext=(6, 4), fontsize=7, color=INK2)
    ax.set_xlabel("Mean input tokens per call")
    ax.set_ylabel("F1")
    ax.set_title("Prompt size against F1")
    fig.tight_layout()
    fig.savefig(os.path.join(figs, "tokens_vs_f1.png"), dpi=200)
    plt.close(fig)

    # ---- Fig 4: CWE identification and line localisation
    k = ev.ec.get("top_k_lines", 3)
    loc = [("cwe_exact", "CWE exact"), ("cwe_family", "CWE family"), ("hit_top1", "Line top-1"),
           (f"hit_top{k}", f"Line top-{k}"), ("hit_any", "Line any")]
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    hs = _bars(ax, [b for _, b in loc], conds, lambda c, g: float(summary.loc[c, dict((b, a) for a, b in loc)[g]]))
    ax.set_ylim(0, 1)
    ax.set_title("CWE identification and line localisation (share of vulnerable functions)")
    ax.legend(hs, [labels[c] for c in conds], ncol=min(6, len(conds)), fontsize=7, loc="upper center",
              bbox_to_anchor=(0.5, -0.1))
    fig.tight_layout()
    fig.savefig(os.path.join(figs, "cwe_and_lines.png"), dpi=200)
    plt.close(fig)

    # ---- Fig 5: consistency across runs
    cons = [("consistency_label", "Label"), ("consistency_cwe", "CWE"), ("consistency_lines", "Lines")]
    fig, ax = plt.subplots(figsize=(5.2, 3.0))
    hs = _bars(ax, [b for _, b in cons], conds, lambda c, g: float(summary.loc[c, dict((b, a) for a, b in cons)[g]]))
    ax.set_ylim(0, 1.05)
    ax.set_title("Agreement across repeated runs (share of functions)")
    ax.legend(hs, [labels[c] for c in conds], ncol=3, fontsize=7, loc="upper center", bbox_to_anchor=(0.5, -0.1))
    fig.tight_layout()
    fig.savefig(os.path.join(figs, "consistency.png"), dpi=200)
    plt.close(fig)

    # ---- Fig 6: accuracy per CWE family (heatmap, sequential)
    fam = subgroups[subgroups["grouping"] == "family"].pivot(index="group", columns="condition", values="P-C")
    fam = fam[[c for c in conds if c in fam.columns]]
    if not fam.empty:
        fig, ax = plt.subplots(figsize=(1.0 + 0.8 * len(fam.columns), 0.9 + 0.35 * len(fam)))
        ax.imshow(fam.values.astype(float), cmap=matplotlib.colors.LinearSegmentedColormap.from_list("b", BLUES),
                  vmin=0, vmax=1, aspect="auto")
        for (i, j), v in np.ndenumerate(fam.values.astype(float)):
            ax.text(j, i, "–" if np.isnan(v) else f"{v:.2f}", ha="center", va="center", fontsize=7,
                    color="#ffffff" if v > 0.55 else INK)
        ax.set_xticks(range(len(fam.columns)), fam.columns)
        ax.set_yticks(range(len(fam)), fam.index)
        ax.grid(False)
        ax.set_title("Pair-correct rate by CWE family")
        fig.tight_layout()
        fig.savefig(os.path.join(figs, "cwe_family_pair_correct.png"), dpi=200)
        plt.close(fig)

    # ---- Fig 7: LLM conditions against the analysers alone
    comp = pd.concat([summary.loc[conds, ["f1", "P-C"]].rename(index=labels),
                      baselines[["f1", "P-C"]].rename(index=lambda s: "SA: " + s)])
    fig, ax = plt.subplots(figsize=(5.6, 0.6 + 0.32 * len(comp)))
    yy = np.arange(len(comp))
    ax.barh(yy - 0.2, comp["P-C"].astype(float), 0.38, color="#2a78d6", label="Pair-correct", edgecolor=SURFACE)
    ax.barh(yy + 0.2, comp["f1"].astype(float).fillna(0), 0.38, color="#eb6834", hatch="//", label="F1",
            edgecolor=SURFACE)
    ax.set_yticks(yy, comp.index, fontsize=7)
    ax.invert_yaxis()
    ax.set_xlim(0, 1)
    ax.grid(axis="y", visible=False)
    ax.set_title("LLM conditions vs static analysers alone")
    ax.legend(fontsize=7, loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(figs, "llm_vs_static_analysis.png"), dpi=200)
    plt.close(fig)

    summary.to_csv(os.path.join(out, "summary_by_condition.csv"))

    # ---- Markdown report
    cov_path = os.path.join(ev.dir, "coverage.json" if ev.split == "test" else "coverage_dev.json")
    cov = json.load(open(cov_path)) if os.path.exists(cov_path) else {}
    s = summary.rename(index=labels)
    L = [f"# Results ({ev.split} split)", "",
         f"{stats['n_samples']} functions ({stats['n_pairs']} vulnerable/patched pairs), conditions "
         f"{', '.join(conds)}, " + (f"run(s) 0–{int(ev.ec['use_runs']) - 1} only" if ev.ec.get("use_runs")
                                    else "majority vote over all runs") + ". Invalid-answer policy: "
         f"`{ev.ec.get('invalid_policy', 'negative')}`. CIs: {ev.ec.get('bootstrap', 2000)} pair-clustered bootstrap resamples.",
         ""]
    if stats.get("incomplete_conditions"):
        L += [f"**Warning:** some conditions are missing samples and were restricted to the common set: "
              f"{stats['incomplete_conditions']}", ""]
    L += ["## Coverage of the added information", "", "```", json.dumps(cov, indent=2), "```", "",
          "## Classification", "",
          md_table(s, ["accuracy", "precision", "recall", "f1", "mcc", "fpr", "fnr", "auc_confidence"]), "",
          "95% CIs (pair bootstrap):", "",
          md_table(s, ["accuracy_ci_low", "accuracy_ci_high", "f1_ci_low", "f1_ci_high", "mcc_ci_low", "mcc_ci_high"]), "",
          "## Pair-wise (PrimeVul) metrics", "",
          "P-C: both versions right. P-V: both called vulnerable. P-B: both called benign. P-R: reversed.", "",
          md_table(s, ["P-C", "P-V", "P-B", "P-R"]), "",
          "## Statistical tests (accuracy on majority predictions)", "",
          "McNemar exact test; Holm correction within each family of comparisons. "
          "`acc_diff` = treatment minus reference, with 95% pair-bootstrap CI.", ""]
    for fam_name in ("main", "controls"):
        rows = stats["tests"].get(fam_name) or []
        if rows:
            t = pd.DataFrame(rows).set_index("comparison")
            L += [f"**{fam_name}**", "", md_table(t, ["acc_diff", "ci_low", "ci_high", "treatment_only_correct",
                                                        "reference_only_correct", "p_mcnemar", "p_mcnemar_holm",
                                                        "pc_diff", "p_mcnemar_pair_correct_holm"], fmt="{:.4f}"), ""]
    it = stats.get("interaction") or {}
    if it:
        L += ["**Interaction (complementarity, RQ4)**", "",
              f"- (D − C) − (B − A) = {it['interaction_acc']:+.4f} "
              f"[{it['ci_low']:+.4f}, {it['ci_high']:+.4f}], bootstrap p = {it['p_bootstrap']:.4f}. {it['explanation']}",
              f"- D − best single source = {it['D_minus_best_single']:+.4f} "
              f"[{it['D_minus_best_single_ci'][0]:+.4f}, {it['D_minus_best_single_ci'][1]:+.4f}]", ""]
    L += ["## Static analysers alone (same functions)", "",
          md_table(baselines, ["accuracy", "precision", "recall", "f1", "mcc", "P-C", "P-V", "P-B"]), "",
          "## CWE identification and line localisation", "",
          "Shares are over all vulnerable functions with a known CWE / with deleted-or-modified fix lines; "
          "a missed detection counts as a miss. `_detected` columns are conditional on detection.", "",
          md_table(s, ["cwe_n", "cwe_exact", "cwe_family", "cwe_exact_detected", "lines_n", "hit_top1",
                       f"hit_top{k}", "hit_any", "line_recall", "mean_distance_when_predicted"]), "",
          "## Reliability and efficiency", "",
          md_table(s, ["consistency_label", "consistency_cwe", "consistency_lines", "acc_run_mean", "acc_run_sd",
                       "invalid_rate", "api_error_rate"]), "",
          md_table(s, ["input_tokens_mean", "output_tokens_mean", "context_tokens_mean", "evidence_items_mean",
                       "latency_s_mean", "cost_usd_total", "context_shrunk_rate"], fmt="{:.2f}"), "",
          "## Subgroups", "",
          "See `subgroups.csv` (has_context, has_findings, CWE family).", ""]
    hf = subgroups[subgroups["grouping"] == "has_findings"].pivot(index="group", columns="condition", values="accuracy")
    if not hf.empty:
        L += ["Accuracy by whether the analysers reported anything for the function:", "",
              md_table(hf, list(hf.columns), index_name="has_findings"), ""]
    L += ["## Figures", ""] + [f"![{f}](figures/{f})" for f in sorted(os.listdir(figs))]
    with open(os.path.join(out, "report.md"), "w", encoding="utf8") as f:
        f.write("\n".join(L) + "\n")
