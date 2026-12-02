"""SUMMARY.md: a one-page, plain-language summary of a run (written by `evaluate`)."""
from __future__ import annotations

import json
import os
from collections import Counter

import pandas as pd

from .data import read_jsonl

LABEL = {"A": "A  code only", "B": "B  + context", "C": "C  + analyser findings", "D": "D  + both",
         "Bp": "Bp placebo context (control)", "Cs": "Cs shuffled findings (control)"}


def _f(x, nd=3):
    try:
        return "-" if pd.isna(x) else f"{x:.{nd}f}"
    except TypeError:
        return str(x)


def write_summary(ev) -> str:
    raw = read_jsonl(os.path.join(ev.dir, "raw_outputs.jsonl" if ev.split == "test" else "raw_outputs_dev.jsonl"))
    s = pd.read_csv(os.path.join(ev.out, "summary_by_condition.csv"), index_col=0)
    st = json.load(open(os.path.join(ev.out, "stats.json")))
    cfg = ev.cfg
    ec = cfg["experiment"]
    ok = [r for r in raw if not r.get("error")]
    done = {(r["sample_id"], r["condition"], r["run"]) for r in ok}
    expected = len(ev.samples) * len(ec.get("conditions", [])) * ec.get("runs", 1)
    runs = sorted({r["run"] for r in ok})
    used = ev.ec.get("use_runs")
    per_cond = Counter(r["condition"] for r in ok)
    spent = sum(r.get("cost_usd", 0) or 0 for r in raw if not r.get("cached"))
    tok_in = sum(r.get("input_tokens", 0) or 0 for r in ok)
    tok_out = sum(r.get("output_tokens", 0) or 0 for r in ok)
    invalid = sum(1 for r in ok if not r.get("pred_parse_ok"))

    L = [f"# Run summary: {cfg['llm'].get('model')}", "",
         "## What was run", "",
         f"- Functions: {len(ev.samples)} ({len(ev.samples) // 2} vulnerable/fixed pairs from PrimeVul)",
         f"- Conditions: {', '.join(s.index)}",
         f"- Runs per condition: {len(runs)} (temperature {cfg['llm'].get('temperature')}, seed {cfg['llm'].get('seed')})"
         + (f"; this summary uses run(s) 0-{int(used) - 1} only" if used else
            ("; results use the majority vote over runs" if len(runs) > 1 else "")),
         f"- Model calls completed: {len(done)} of {expected}"
         + ("" if len(done) >= expected else "  **(INCOMPLETE: run again to finish)**"),
         f"- Unreadable answers: {invalid} ({invalid / max(len(ok), 1):.1%}); failed calls: {len(raw) - len(ok)}",
         f"- Tokens: {tok_in:,} in, {tok_out:,} out" + (f"; cost ${spent:.2f}" if spent > 0 else ""), "",
         "## Results", "",
         "Chance level: accuracy 0.5, MCC 0. Pair-correct = both the vulnerable and the fixed version "
         "judged correctly (the strictest measure).", "",
         "| Condition | Accuracy | MCC [95% CI] | Recall | False-pos. rate | Pair-correct |",
         "|---|---|---|---|---|---|"]
    for c, r in s.iterrows():
        L.append(f"| {LABEL.get(c, c)} | {_f(r['accuracy'])} | {_f(r['mcc'])} [{_f(r['mcc_ci_low'])}, "
                 f"{_f(r['mcc_ci_high'])}] | {_f(r['recall'])} | {_f(r['fpr'])} | {_f(r['P-C'])} |")
    L += ["", "## Tests (McNemar, Holm-corrected)", "",
          "| Comparison | Accuracy change [95% CI] | p | Pair-correct change | p |", "|---|---|---|---|---|"]
    for fam in ("main", "controls"):
        for t in st["tests"].get(fam, []):
            L.append(f"| {t['comparison']} | {t['acc_diff']:+.3f} [{t['ci_low']:+.3f}, {t['ci_high']:+.3f}] | "
                     f"{_f(t['p_mcnemar_holm'])} | {t['pc_diff']:+.3f} | {_f(t['p_mcnemar_pair_correct_holm'])} |")
    it = st.get("interaction") or {}
    if it:
        L += ["", f"Interaction (are context and findings complementary?): {it['interaction_acc']:+.3f} "
                  f"[{it['ci_low']:+.3f}, {it['ci_high']:+.3f}], p = {_f(it['p_bootstrap'])}."]
    sub = os.path.join(ev.out, "subgroups.csv")
    if os.path.exists(sub):
        g = pd.read_csv(sub)
        nf = g[(g.grouping == "has_findings") & (g.group.astype(str) == "False") & (g.condition == "C")]
        yf = g[(g.grouping == "has_findings") & (g.group.astype(str) == "True") & (g.condition == "C")]
        if len(nf) and len(yf):
            L += ["", "## Does the model follow the analysers? (condition C)", "",
                  f"- No findings shown ({int(nf.n_samples.iloc[0])} functions): called vulnerable "
                  f"{_f(nf.recall.iloc[0], 2)} of vulnerable and {_f(nf.fpr.iloc[0], 2)} of fixed functions.",
                  f"- Findings shown ({int(yf.n_samples.iloc[0])} functions): called vulnerable "
                  f"{_f(yf.recall.iloc[0], 2)} of vulnerable and {_f(yf.fpr.iloc[0], 2)} of fixed functions.",
                  "- Similar numbers for vulnerable and fixed mean the decision follows whether tools "
                  "reported anything, not the code."]
    L += ["", f"Full details: `{os.path.relpath(os.path.join(ev.out, 'report.md'), ev.dir)}` in the run folder."]
    text = "\n".join(L) + "\n"
    with open(os.path.join(ev.out, "SUMMARY.md"), "w", encoding="utf8") as f:
        f.write(text)
    return text
