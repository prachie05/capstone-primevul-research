"""Module 4b: Evaluator. Turns raw outputs into metrics, statistical tests, tables,
figures and a Markdown report.

Aggregation across the repeated runs: the MAJORITY label (use an odd number of runs).
Unparseable answers follow `invalid_policy` ("negative" = counted as 'not vulnerable',
so they hurt recall; their rate is reported per condition).
"""
from __future__ import annotations

import json
import os
from collections import Counter
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

from . import cwe as cwe_mod
from .data import load_manifest, read_jsonl
from .stats import ClusterBootstrap, holm, mcnemar_exact

MAIN_COMPARISONS = [("A", "B"), ("A", "C"), ("A", "D"), ("B", "D"), ("C", "D")]
CONTROL_COMPARISONS = [("Bp", "B"), ("Cs", "C")]
COND_ORDER = ["A", "B", "C", "D", "Bp", "Cs"]
COND_LABEL = {"A": "A code only", "B": "B +context", "C": "C +evidence", "D": "D +both",
              "Bp": "Bp placebo context", "Cs": "Cs shuffled evidence"}


# --------------------------------------------------------------------------- metric primitives

def confusion(y: np.ndarray, yhat: np.ndarray) -> Dict[str, int]:
    y, yhat = np.asarray(y, bool), np.asarray(yhat, bool)
    return {"tp": int(np.sum(y & yhat)), "tn": int(np.sum(~y & ~yhat)),
            "fp": int(np.sum(~y & yhat)), "fn": int(np.sum(y & ~yhat))}


def classification(y, yhat) -> Dict[str, float]:
    c = confusion(y, yhat)
    tp, tn, fp, fn = c["tp"], c["tn"], c["fp"], c["fn"]
    n = tp + tn + fp + fn

    def div(a, b):
        return a / b if b else float("nan")
    prec, rec = div(tp, tp + fp), div(tp, tp + fn)
    f1 = div(2 * prec * rec, prec + rec) if not (np.isnan(prec) or np.isnan(rec)) else float("nan")
    den = np.sqrt(float(tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / den if den else 0.0
    return {"accuracy": div(tp + tn, n), "precision": prec, "recall": rec, "f1": f1, "mcc": mcc,
            "fpr": div(fp, fp + tn), "fnr": div(fn, fn + tp), **c}


def pairwise(df_pairs: pd.DataFrame) -> Dict[str, float]:
    """PrimeVul pair-wise metrics. Input: one row per pair with vuln_pred, pat_pred."""
    v, p = df_pairs["vuln_pred"].astype(bool), df_pairs["pat_pred"].astype(bool)
    n = len(df_pairs)
    return {"P-C": float(np.mean(v & ~p)) if n else np.nan,     # correct on both
            "P-V": float(np.mean(v & p)) if n else np.nan,      # both called vulnerable
            "P-B": float(np.mean(~v & ~p)) if n else np.nan,    # both called benign
            "P-R": float(np.mean(~v & p)) if n else np.nan}     # reversed


# --------------------------------------------------------------------------- loading

class Evaluator:
    def __init__(self, cfg: dict, split: str = "test"):
        self.cfg = cfg
        self.ec = cfg.get("evaluation", {})
        self.dir = cfg["run_dir"]
        self.split = split
        sfx = "" if split == "test" else "_dev"
        ur = self.ec.get("use_runs")
        # a run subset gets its own folder, so it never overwrites the all-runs results
        self.out = os.path.join(self.dir, "results" + sfx + (f"_runs{int(ur)}" if ur else ""))
        if self.ec.get("results_dir"):          # write somewhere else, leaving the run folder untouched
            self.out = os.path.abspath(self.ec["results_dir"])
        os.makedirs(os.path.join(self.out, "figures"), exist_ok=True)
        self.samples = {s.id: s for s in load_manifest(os.path.join(
            self.dir, "manifest.jsonl" if split == "test" else "manifest_dev.jsonl"))}
        self.prep = {d["id"]: d for d in read_jsonl(os.path.join(self.dir, f"prepared{sfx}.jsonl"))}
        self.raw = self._load_raw(os.path.join(self.dir, f"raw_outputs{sfx}.jsonl"))

    def _load_raw(self, path: str) -> pd.DataFrame:
        rows = read_jsonl(path)
        latest = {}
        for r in rows:   # later rows (retries) replace earlier ones
            k = (r["sample_id"], r["condition"], r["run"])
            if k not in latest or latest[k].get("error"):
                latest[k] = r
        df = pd.DataFrame(list(latest.values()))
        df = df[df["sample_id"].isin(self.samples)]
        if self.ec.get("use_runs"):       # e.g. 1: report only run 0 while later runs are still going
            df = df[df["run"] < int(self.ec["use_runs"])]
        df["label"] = df["sample_id"].map(lambda i: self.samples[i].label)
        df["version"] = df["sample_id"].map(lambda i: self.samples[i].version)
        policy = self.ec.get("invalid_policy", "negative")
        valid = df["pred_label"].notna()
        df["invalid"] = ~valid
        if policy == "negative":
            df["pred_eff"] = df["pred_label"].where(valid, False).astype(bool)
        elif policy == "positive":
            df["pred_eff"] = df["pred_label"].where(valid, True).astype(bool)
        else:
            raise ValueError("invalid_policy must be 'negative' or 'positive'")
        return df

    # --------------------------------------------------------------- aggregation
    def majority(self) -> pd.DataFrame:
        out = []
        for (sid, cond), g in self.raw.groupby(["sample_id", "condition"]):
            g = g.sort_values("run")
            votes = g["pred_eff"].astype(int)
            maj = votes.mean() > 0.5
            cwes = [c for c, e in zip(g["pred_cwe"], g["pred_eff"]) if e and c]
            agree = g[g["pred_eff"] == maj]
            lines = agree.iloc[0]["pred_lines"] if len(agree) else []
            confs = [c for c in g["pred_confidence"] if c is not None and not pd.isna(c)]
            s = self.samples[sid]
            out.append({
                "sample_id": sid, "pair_id": s.pair_id, "condition": cond, "label": s.label,
                "version": s.version, "pred": bool(maj), "correct": bool(maj) == s.label,
                "pred_cwe": Counter(cwes).most_common(1)[0][0] if (maj and cwes) else None,
                "pred_lines": list(lines) if maj else [], "confidence": float(np.mean(confs)) if confs else np.nan,
                "n_runs": len(g), "invalid_runs": int(g["invalid"].sum()),
                "label_agree": votes.nunique() == 1,
                "cwe_agree": len(set(c if e else None for c, e in zip(g["pred_cwe"], g["pred_eff"]))) == 1,
                "lines_agree": len(set(tuple(l) if e else () for l, e in zip(g["pred_lines"], g["pred_eff"]))) == 1,
                "has_context": bool(self.prep[sid]["context_text"].strip()),
                "has_findings": bool(self.prep[sid]["findings"]),
                "family": cwe_mod.family(self.samples[s.id].cwe if s.label else self._pair_cwe(s.pair_id)),
            })
        return pd.DataFrame(out)

    def _pair_cwe(self, pair_id: str) -> Optional[str]:
        if not hasattr(self, "_pair_cwe_map"):
            self._pair_cwe_map = {s.pair_id: s.cwe for s in self.samples.values() if s.label}
        return self._pair_cwe_map.get(pair_id)

    # --------------------------------------------------------------- metric blocks
    def _pairs_frame(self, m: pd.DataFrame) -> pd.DataFrame:
        v = m[m["version"] == "vuln"].set_index("pair_id")["pred"].rename("vuln_pred")
        p = m[m["version"] == "patched"].set_index("pair_id")["pred"].rename("pat_pred")
        return pd.concat([v, p], axis=1).dropna()

    def cwe_metrics(self, m: pd.DataFrame) -> Dict[str, float]:
        rows = m[m["label"]]
        exact, fam, det_exact, det_fam, n, n_det = 0, 0, 0, 0, 0, 0
        for _, r in rows.iterrows():
            gold = self.samples[r["sample_id"]].cwes
            if not gold:
                continue
            n += 1
            e = r["pred"] and cwe_mod.exact_match(r["pred_cwe"], gold)
            f = r["pred"] and cwe_mod.family_match(r["pred_cwe"], gold)
            exact += e
            fam += f
            if r["pred"]:
                n_det += 1
                det_exact += e
                det_fam += f
        return {"cwe_n": n, "cwe_exact": exact / n if n else np.nan, "cwe_family": fam / n if n else np.nan,
                "cwe_exact_detected": det_exact / n_det if n_det else np.nan,
                "cwe_family_detected": det_fam / n_det if n_det else np.nan}

    def line_metrics(self, m: pd.DataFrame) -> Dict[str, float]:
        k = self.ec.get("top_k_lines", 3)
        rows = m[m["label"]]
        res = {"hit_any": [], "hit_top1": [], f"hit_top{k}": [], "line_recall": [], "line_precision": [],
               "distance": [], "detected": []}
        for _, r in rows.iterrows():
            gold = set(self.samples[r["sample_id"]].gt_lines)
            if not gold:
                continue      # insert-only fixes: no vulnerable line to find
            pred = list(r["pred_lines"]) if r["pred"] else []
            ps = set(pred)
            res["detected"].append(bool(r["pred"]))
            res["hit_any"].append(bool(ps & gold))
            res["hit_top1"].append(bool(pred) and pred[0] in gold)
            res[f"hit_top{k}"].append(bool(set(pred[:k]) & gold))
            res["line_recall"].append(len(ps & gold) / len(gold))
            if pred:
                res["line_precision"].append(len(ps & gold) / len(ps))
                res["distance"].append(min(abs(p - g) for p in pred for g in gold))
        n = len(res["detected"])
        out = {"lines_n": n}
        for key in ("hit_any", "hit_top1", f"hit_top{k}", "line_recall"):
            out[key] = float(np.mean(res[key])) if n else np.nan
        out["line_precision_when_predicted"] = float(np.mean(res["line_precision"])) if res["line_precision"] else np.nan
        out["mean_distance_when_predicted"] = float(np.mean(res["distance"])) if res["distance"] else np.nan
        return out

    def efficiency(self, cond: str) -> Dict[str, float]:
        g = self.raw[self.raw["condition"] == cond]
        return {"input_tokens_mean": g["input_tokens"].mean(), "output_tokens_mean": g["output_tokens"].mean(),
                "context_tokens_mean": g["context_tokens"].mean(), "evidence_items_mean": g["evidence_count"].mean(),
                "latency_s_mean": g["latency_s"].mean(), "latency_s_p95": g["latency_s"].quantile(0.95),
                "cost_usd_total": g["cost_usd"].sum(), "cost_usd_per_call": g["cost_usd"].mean(),
                "invalid_rate": g["invalid"].mean(), "api_error_rate": g["error"].notna().mean() if "error" in g else 0.0,
                "context_shrunk_rate": g["context_shrunk"].mean()}

    def per_run(self, cond: str) -> Dict[str, float]:
        g = self.raw[self.raw["condition"] == cond]
        accs, f1s = [], []
        for _, gr in g.groupby("run"):
            c = classification(gr["label"].values, gr["pred_eff"].values)
            accs.append(c["accuracy"])
            f1s.append(c["f1"])
        return {"acc_run_mean": np.mean(accs), "acc_run_sd": np.std(accs, ddof=1) if len(accs) > 1 else 0.0,
                "f1_run_mean": np.nanmean(f1s), "f1_run_sd": np.nanstd(f1s, ddof=1) if len(f1s) > 1 else 0.0}

    # --------------------------------------------------------------- main
    def evaluate(self) -> dict:
        m = self.majority()
        m.to_csv(os.path.join(self.out, "predictions_majority.csv"), index=False)
        conds = [c for c in COND_ORDER if c in set(m["condition"])]
        nb, seed = self.ec.get("bootstrap", 2000), self.ec.get("seed", 7)

        # all conditions must cover the same samples (paired design)
        sets = {c: set(m[m["condition"] == c]["sample_id"]) for c in conds}
        common = set.intersection(*sets.values()) if sets else set()
        incomplete = {c: len(s - common) for c, s in sets.items() if s - common}
        m = m[m["sample_id"].isin(common)]
        ids = sorted(common)
        pair_of = np.array([self.samples[i].pair_id for i in ids])
        boot = ClusterBootstrap(pair_of, nb, seed)
        y = np.array([self.samples[i].label for i in ids])
        pred = {c: m[m["condition"] == c].set_index("sample_id").loc[ids, "pred"].to_numpy(bool) for c in conds}
        corr = {c: pred[c] == y for c in conds}

        summary = {}
        for c in conds:
            mc = m[m["condition"] == c]
            row = {**classification(y, pred[c]), **pairwise(self._pairs_frame(mc)),
                   **self.cwe_metrics(mc), **self.line_metrics(mc), **self.per_run(c), **self.efficiency(c),
                   "consistency_label": mc["label_agree"].mean(), "consistency_cwe": mc["cwe_agree"].mean(),
                   "consistency_lines": mc["lines_agree"].mean()}
            for metric, fn in (("accuracy", lambda idx, c=c: np.mean(corr[c][idx])),
                               ("f1", lambda idx, c=c: classification(y[idx], pred[c][idx])["f1"]),
                               ("mcc", lambda idx, c=c: classification(y[idx], pred[c][idx])["mcc"])):
                est, lo, hi, _ = boot.ci(fn)
                row[f"{metric}_ci_low"], row[f"{metric}_ci_high"] = lo, hi
            summary[c] = row
        summary_df = pd.DataFrame(summary).T
        summary_df.index.name = "condition"
        summary_df.to_csv(os.path.join(self.out, "summary_by_condition.csv"))

        tests = self._tests(conds, corr, pred, y, ids, boot)
        interaction = self._interaction(conds, corr, boot)
        baselines = self._baselines(ids, y)
        subgroups = self._subgroups(m, conds)
        report = {"n_samples": len(ids), "n_pairs": len(set(pair_of)), "conditions": conds,
                  "incomplete_conditions": incomplete, "tests": tests, "interaction": interaction}
        with open(os.path.join(self.out, "stats.json"), "w") as f:
            json.dump(report, f, indent=2, default=float)
        baselines.to_csv(os.path.join(self.out, "baselines_static_analysis.csv"))
        subgroups.to_csv(os.path.join(self.out, "subgroups.csv"), index=False)
        from .report import write_report
        write_report(self, summary_df, report, baselines, subgroups, m)
        from .summary import write_summary
        write_summary(self)
        return report

    def _tests(self, conds, corr, pred, y, ids, boot) -> Dict[str, list]:
        out = {}
        pair_index = {}
        for i, sid in enumerate(ids):
            pair_index.setdefault(self.samples[sid].pair_id, {})[self.samples[sid].version] = i
        full_pairs = [(d["vuln"], d["patched"]) for d in pair_index.values() if len(d) == 2]
        vi = np.array([a for a, _ in full_pairs])
        pi = np.array([b for _, b in full_pairs])
        for family_name, comps in (("main", MAIN_COMPARISONS), ("controls", CONTROL_COMPARISONS)):
            comps = [(a, b) for a, b in comps if a in conds and b in conds]
            rows = []
            for a, b in comps:
                mc = mcnemar_exact(corr[b], corr[a])     # b = treatment, a = reference
                est, lo, hi, _ = boot.ci(lambda idx, a=a, b=b: np.mean(corr[b][idx]) - np.mean(corr[a][idx]))
                pc_a = pred[a][vi] & ~pred[a][pi]
                pc_b = pred[b][vi] & ~pred[b][pi]
                mpc = mcnemar_exact(pc_b, pc_a)
                rows.append({"comparison": f"{b} vs {a}", "acc_diff": est, "ci_low": lo, "ci_high": hi,
                             "treatment_only_correct": mc["x_only"], "reference_only_correct": mc["y_only"],
                             "p_mcnemar": mc["p"], "pc_diff": float(np.mean(pc_b) - np.mean(pc_a)),
                             "p_mcnemar_pair_correct": mpc["p"]})
            if rows:
                for key in ("p_mcnemar", "p_mcnemar_pair_correct"):
                    adj = holm([r[key] for r in rows])
                    for r, p in zip(rows, adj):
                        r[key + "_holm"] = p
            out[family_name] = rows
        return out

    def _interaction(self, conds, corr, boot) -> dict:
        if not all(c in conds for c in "ABCD"):
            return {}
        a, b, c, d = (corr[k].astype(float) for k in "ABCD")
        est, lo, hi, p = boot.ci(lambda idx: np.mean((d[idx] - c[idx]) - (b[idx] - a[idx])))
        comp = boot.ci(lambda idx: np.mean(d[idx]) - max(np.mean(b[idx]), np.mean(c[idx])))
        return {"interaction_acc": est, "ci_low": lo, "ci_high": hi, "p_bootstrap": p,
                "explanation": "(D - C) - (B - A) in accuracy: > 0 means context helps more when evidence "
                               "is present (synergy); < 0 means the two overlap (redundancy).",
                "D_minus_best_single": comp[0], "D_minus_best_single_ci": [comp[1], comp[2]]}

    def _baselines(self, ids: List[str], y: np.ndarray) -> pd.DataFrame:
        """The analysers alone: predict 'vulnerable' if a tool reports any finding."""
        rows = {}
        tools = sorted({f["tool"] for i in ids for f in self.prep[i]["findings"]})
        variants = {f"{t} (any finding)": (lambda fs, t=t: any(f["tool"] == t for f in fs)) for t in tools}
        variants["union (any finding)"] = lambda fs: len(fs) > 0
        variants["union (medium+ severity)"] = lambda fs: any(f["severity"] in ("high", "medium") for f in fs)
        variants["majority of tools"] = lambda fs: len({f["tool"] for f in fs}) >= 2
        for name, fn in variants.items():
            yhat = np.array([fn(self.prep[i]["findings"]) for i in ids])
            pf = pd.DataFrame({"pair_id": [self.samples[i].pair_id for i in ids],
                               "version": [self.samples[i].version for i in ids], "pred": yhat})
            pr = pd.concat([pf[pf.version == "vuln"].set_index("pair_id")["pred"].rename("vuln_pred"),
                            pf[pf.version == "patched"].set_index("pair_id")["pred"].rename("pat_pred")],
                           axis=1).dropna()
            rows[name] = {**classification(y, yhat), **pairwise(pr)}
        return pd.DataFrame(rows).T

    def _subgroups(self, m: pd.DataFrame, conds: List[str]) -> pd.DataFrame:
        rows = []
        top = [f for f, _ in Counter(m[(m["condition"] == conds[0]) & m["label"]]["family"]).most_common(8)]
        groupings = {"has_context": m["has_context"], "has_findings": m["has_findings"],
                     "family": m["family"].where(m["family"].isin(top), "other/rare")}
        for gname, col in groupings.items():
            for val in sorted(col.unique(), key=str):
                sub = m[col == val]
                for c in conds:
                    sc = sub[sub["condition"] == c]
                    if sc.empty:
                        continue
                    pr = pairwise(self._pairs_frame(sc))
                    rows.append({"grouping": gname, "group": str(val), "condition": c,
                                 "n_samples": len(sc), "accuracy": sc["correct"].mean(),
                                 "recall": sc[sc["label"]]["pred"].mean() if sc["label"].any() else np.nan,
                                 "fpr": sc[~sc["label"]]["pred"].mean() if (~sc["label"]).any() else np.nan,
                                 "P-C": pr["P-C"]})
        return pd.DataFrame(rows)
