"""Side-by-side table of several result folders (e.g. two models) for the paper."""
from __future__ import annotations

import json
import os
from typing import List

import pandas as pd

METRICS = ["accuracy", "mcc", "f1", "recall", "fpr", "P-C", "P-V", "P-B", "P-R", "hit_top1", "cwe_family"]


def compare(result_dirs: List[str], labels: List[str], out: str) -> str:
    rows = []
    tests = []
    for d, lab in zip(result_dirs, labels):
        s = pd.read_csv(os.path.join(d, "summary_by_condition.csv"), index_col=0)
        for cond, r in s.iterrows():
            rows.append({"model": lab, "condition": cond, **{m: r.get(m) for m in METRICS},
                         "mcc_ci": f"[{r['mcc_ci_low']:.3f}, {r['mcc_ci_high']:.3f}]"})
        st = json.load(open(os.path.join(d, "stats.json")))
        for fam in ("main", "controls"):
            for t in st["tests"].get(fam, []):
                tests.append({"model": lab, "comparison": t["comparison"], "acc_diff": t["acc_diff"],
                              "ci": f"[{t['ci_low']:+.3f}, {t['ci_high']:+.3f}]", "p_holm": t["p_mcnemar_holm"],
                              "pc_diff": t["pc_diff"], "pc_p_holm": t["p_mcnemar_pair_correct_holm"]})
        it = st.get("interaction") or {}
        if it:
            tests.append({"model": lab, "comparison": "interaction (D-C)-(B-A)", "acc_diff": it["interaction_acc"],
                          "ci": f"[{it['ci_low']:+.3f}, {it['ci_high']:+.3f}]", "p_holm": it["p_bootstrap"],
                          "pc_diff": float("nan"), "pc_p_holm": float("nan")})
    a, b = pd.DataFrame(rows), pd.DataFrame(tests)
    fmt = lambda df: df.to_markdown(index=False, floatfmt=".3f") if hasattr(df, "to_markdown") else df.to_string(index=False)
    try:
        text = ("# Model comparison\n\n## Metrics by model and condition\n\n" + fmt(a) +
                "\n\n## Tests by model\n\n" + fmt(b) + "\n")
    except ImportError:            # tabulate missing
        text = ("# Model comparison\n\n## Metrics by model and condition\n\n```\n" + a.to_string(index=False, float_format="%.3f") +
                "\n```\n\n## Tests by model\n\n```\n" + b.to_string(index=False, float_format="%.3f") + "\n```\n")
    with open(out, "w", encoding="utf8") as f:
        f.write(text)
    a.to_csv(os.path.splitext(out)[0] + "_metrics.csv", index=False)
    b.to_csv(os.path.splitext(out)[0] + "_tests.csv", index=False)
    return text
