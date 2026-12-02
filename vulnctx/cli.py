"""Command line entry point.

  python -m vulnctx download --config config.yaml   (PrimeVul paired files from Hugging Face)
  python -m vulnctx sample   --config config.yaml
  python -m vulnctx prepare  --config config.yaml [--split dev]
  python -m vulnctx check-llm --config config.yaml  (5 real calls: JSON ok? seconds per call? total time)
  python -m vulnctx reuse-inputs --config new.yaml --source-run runs/old  (same sample+inputs, new model)
  python -m vulnctx evaluate --config c.yaml --use-runs 1   (run 0 only -> results_runs1/)
  python -m vulnctx compare --results runs/a/results_runs1 runs/b/results --labels 7B 14B [--out f.md]
  python -m vulnctx estimate --config config.yaml [--split dev]  (tokens and cost, no API calls)
  python -m vulnctx run      --config config.yaml [--split dev] [--limit N]
  python -m vulnctx evaluate --config config.yaml [--split dev]
  python -m vulnctx all      --config config.yaml           (all four in order)
  python -m vulnctx toy      --out toy_run                  (offline smoke test, fake LLM)
"""
from __future__ import annotations

import argparse
import copy
import os
import sys

import yaml

DEFAULTS = {
    "run_dir": "runs/main",
    "data": {"primevul_file": "", "dev_file": "", "n_pairs": 500, "dev_pairs": 50, "seed": 42,
             "strip_comments": True, "max_func_tokens": 3000},
    "source": {"method": "auto", "cache_dir": "cache", "workers": 4},
    "context": {"backend": "auto", "max_tokens": 1500, "priority": ["macros", "types", "globals", "callees", "callers"]},
    "static_analysis": {"tools": ["cppcheck", "flawfinder", "semgrep"], "semgrep_config": "p/c",
                        "max_findings": 15, "timeout": 300},
    "experiment": {"conditions": ["A", "B", "C", "D", "Bp", "Cs"], "runs": 3, "workers": 4,
                   "max_prompt_tokens": 8000},
    "llm": {"provider": "fake", "model": "fake-detector", "temperature": 0.0, "max_tokens": 512,
            "price_per_mtok_input": 0.0, "price_per_mtok_output": 0.0},
    "evaluation": {"invalid_policy": "negative", "bootstrap": 2000, "seed": 7, "top_k_lines": 3},
}


def merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_config(path: str) -> dict:
    with open(path) as f:
        cfg = merge(DEFAULTS, yaml.safe_load(f) or {})
    base = os.path.dirname(os.path.abspath(path))
    for sect, key in (("data", "primevul_file"), ("data", "dev_file"), ("source", "cache_dir")):
        v = cfg[sect].get(key)
        if v and not os.path.isabs(v):
            cfg[sect][key] = os.path.join(base, v)
    if not os.path.isabs(cfg["run_dir"]):
        cfg["run_dir"] = os.path.join(base, cfg["run_dir"])
    return cfg


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="vulnctx")
    ap.add_argument("stage", choices=["download", "sample", "prepare", "reuse-inputs", "compare", "estimate", "check-llm", "run", "evaluate", "all", "toy"])
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--split", choices=["test", "dev"], default="test")
    ap.add_argument("--limit", type=int, default=None, help="run only the first N pairs (pilot)")
    ap.add_argument("--out", default="toy_run", help="output folder for the toy stage")
    ap.add_argument("--source-run", default=None,
                    help="reuse-inputs: run folder whose sample and prepared inputs to copy")
    ap.add_argument("--results", nargs="+", default=None, help="compare: result folders")
    ap.add_argument("--labels", nargs="+", default=None, help="compare: one label per result folder")
    ap.add_argument("--results-dir", default=None,
                    help="evaluate: write results here instead of inside the run folder")
    ap.add_argument("--use-runs", type=int, default=None,
                    help="evaluate only runs 0..N-1 (results go to results_runsN/)")
    a = ap.parse_args(argv)

    from .evaluate import Evaluator
    from .runner import ExperimentRunner, log

    if a.stage == "compare":
        from .compare import compare
        if not a.results or not a.labels or len(a.results) != len(a.labels):
            raise SystemExit("compare: give --results DIR... and the same number of --labels")
        out = os.path.join(os.path.dirname(os.path.abspath(a.results[-1].rstrip("/"))), "..", "model_comparison.md")
        out = os.path.abspath(a.out if a.out != "toy_run" else out)
        print(compare(a.results, a.labels, out))
        log(f"compare: written to {out}")
        return

    if a.stage == "toy":
        from .toy import make_toy_dataset
        os.makedirs(a.out, exist_ok=True)
        path = make_toy_dataset(a.out)
        cfg = merge(DEFAULTS, {"run_dir": os.path.join(os.path.abspath(a.out), "run"),
                               "data": {"primevul_file": path, "n_pairs": 1000},
                               "source": {"method": "git", "cache_dir": os.path.join(os.path.abspath(a.out), "cache")},
                               "llm": {"provider": "fake", "temperature": 0.7, "price_per_mtok_input": 0.15,
                                       "price_per_mtok_output": 0.6},
                               "evaluation": {"bootstrap": 500}})
        with open(os.path.join(a.out, "config.yaml"), "w") as f:
            yaml.safe_dump(cfg, f, sort_keys=False)
        r = ExperimentRunner(cfg)
        r.sample(); r.prepare(); r.run()
        Evaluator(cfg).evaluate()
        log(f"toy run complete: {os.path.join(cfg['run_dir'], 'results', 'report.md')}")
        return

    cfg = load_config(a.config)
    if a.stage == "download":
        from .download import FILES, download
        dc = cfg["data"]
        data_dir = os.path.dirname(dc["primevul_file"])
        wanted = [os.path.basename(p) for p in (dc["primevul_file"], dc.get("dev_file")) if p]
        for w, p in zip(wanted, (dc["primevul_file"], dc.get("dev_file"))):
            if os.path.dirname(p) != data_dir:
                raise SystemExit("download: primevul_file and dev_file must be in the same folder")
        unknown = [w for w in wanted if w not in FILES]
        if unknown:
            raise SystemExit(f"download: {unknown} is not a PrimeVul paired file name {FILES}")
        download(data_dir, wanted)
        return
    r = ExperimentRunner(cfg)
    if a.stage in ("sample", "all"):
        r.sample()
    if a.stage in ("prepare", "all"):
        r.prepare(a.split)
    if a.stage == "check-llm":
        r.check_llm()
    if a.stage == "estimate":
        r.estimate(a.split)
    if a.stage in ("run", "all"):
        r.run(a.split, a.limit)
    if a.stage == "reuse-inputs":
        import shutil
        src = os.path.abspath(a.source_run)
        os.makedirs(cfg["run_dir"], exist_ok=True)
        for name in ("manifest.jsonl", "prepared.jsonl", "coverage.json", "sampling_stats.json"):
            if os.path.exists(os.path.join(cfg["run_dir"], name)):
                log(f"reuse-inputs: {name} already present, kept")
            elif os.path.exists(os.path.join(src, name)):
                shutil.copy2(os.path.join(src, name), os.path.join(cfg["run_dir"], name))
                log(f"reuse-inputs: copied {name}")
        return
    if a.stage in ("evaluate", "all"):
        if a.use_runs:
            cfg["evaluation"]["use_runs"] = a.use_runs
        if a.results_dir:
            cfg["evaluation"]["results_dir"] = a.results_dir
        ev = Evaluator(cfg, a.split)
        rep = ev.evaluate()
        log(f"evaluate: report at {os.path.join(ev.out, 'report.md')}")


if __name__ == "__main__":
    main(sys.argv[1:])
