#!/usr/bin/env python3
"""Runs the gpt-4.1-mini part of the experiment, start to finish, on any computer.

    python run_gpt41mini.py

It reuses the exact inputs of the 7B run (put them in inputs/, see README_GPT41MINI.md),
shows the estimated cost and asks before spending anything, stops at a hard cost cap,
and at the end packs everything into <run folder>_results.zip to send back.
Options: --model gpt-4.1 / gpt-4.1-mini, --temperature 0, --cap (default: twice the estimate).
If it stops for any reason, run the same command again: finished calls are never repeated
or paid for twice.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
INPUTS = os.path.join(HERE, "inputs")
RUN_DIR = os.path.join(HERE, "runs", "gpt41mini")
REQUIRED = ["manifest.jsonl", "prepared.jsonl", "config.yaml"]
OPTIONAL = ["coverage.json", "sampling_stats.json"]
# USD per 1M tokens (input, output), OpenAI standard tier, Nov 2026. Non-reasoning models only:
# they accept a fixed temperature and seed, as the design needs.
PRICES = {"gpt-4.1-mini": (0.40, 1.60), "gpt-4.1": (2.00, 8.00), "gpt-4o-mini": (0.15, 0.60)}


def run_name(model, temperature, temp7):
    """Folder name per model and temperature, so different settings never share a folder.
    (gpt-4.1-mini at the 7B's temperature keeps its original name, runs/gpt41mini.)"""
    slug = model.replace("-", "").replace(".", "")
    if model == "gpt-4.1-mini" and temperature == temp7:
        return slug
    return f"{slug}_t{('%g' % temperature).replace('.', 'p')}"


def say(msg=""):
    print(msg, flush=True)


def fail(msg):
    say("\nSTOPPED: " + msg)
    sys.exit(1)


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="gpt-4.1-mini", choices=sorted(PRICES), help="OpenAI model (default gpt-4.1-mini)")
    ap.add_argument("--temperature", type=float, default=None,
                    help="sampling temperature (default: the 7B run's, from inputs/config.yaml)")
    ap.add_argument("--cap", type=float, default=None,
                    help="hard spending limit in USD (default: twice the estimate, as a guard against bugs)")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    ap.add_argument("--fake", action="store_true", help="offline test with a fake model (no API, no cost)")
    ap.add_argument("--estimate-only", action="store_true", help="check inputs and show the cost, then stop")
    a = ap.parse_args()
    global RUN_DIR
    MODEL = a.model
    PRICE_IN, PRICE_OUT = PRICES[MODEL]

    say(f"=== {MODEL} run ===")
    if sys.version_info < (3, 9):
        fail("Python 3.9 or newer is needed (you have %s)." % sys.version.split()[0])
    try:
        import yaml, pandas, numpy, scipy, sklearn, matplotlib, requests  # noqa: F401
    except ImportError as e:
        fail(f"missing Python package '{e.name}'. Run:  pip install -r requirements-min.txt")

    from vulnctx.cli import DEFAULTS, merge
    from vulnctx.data import load_manifest, read_jsonl
    from vulnctx.evaluate import Evaluator
    from vulnctx.runner import ExperimentRunner

    # ---- 1. inputs
    say("\n[1/6] Checking the input files in inputs/ ...")
    missing = [f for f in REQUIRED if not os.path.exists(os.path.join(INPUTS, f))]
    if missing:
        fail(f"inputs/ is missing {missing}. See README_GPT41MINI.md, step 2.")
    samples = load_manifest(os.path.join(INPUTS, "manifest.jsonl"))
    prepared = {d["id"] for d in read_jsonl(os.path.join(INPUTS, "prepared.jsonl"))}
    lost = [s.id for s in samples if s.id not in prepared]
    if lost:
        fail(f"prepared.jsonl does not match manifest.jsonl ({len(lost)} functions missing). "
             "Copy both files from the same run folder.")
    cfg7 = yaml.safe_load(open(os.path.join(INPUTS, "config.yaml"), encoding="utf8"))
    temp7 = cfg7["llm"].get("temperature", 0.0)
    temperature = temp7 if a.temperature is None else a.temperature
    name = "fake_test" if a.fake else run_name(MODEL, temperature, temp7)
    RUN_DIR = os.path.join(HERE, "runs", name)          # one folder per model + temperature
    say(f"      ok: {len(samples)} functions; seed {cfg7['llm'].get('seed')} and other settings from the 7B "
        f"config; temperature {temperature:g}" + (" (the 7B's)" if temperature == temp7 else f" (the 7B used {temp7:g})"))

    # ---- 2. settings: identical to the 7B run except the model, 1 run, and the cost cap
    say("\n[2/6] Preparing the run folder ...")
    exp7 = cfg7.get("experiment", {})
    llm = {"provider": "openai", "model": MODEL, "base_url": "https://api.openai.com/v1",
           "api_key_env": "OPENAI_API_KEY", "temperature": temperature,
           "max_tokens": cfg7["llm"].get("max_tokens", 400), "seed": cfg7["llm"].get("seed", 1234),
           "json_mode": True, "rpm": 90, "price_per_mtok_input": PRICE_IN, "price_per_mtok_output": PRICE_OUT}
    if a.fake:
        llm = {"provider": "fake", "model": "fake-" + MODEL, "temperature": llm["temperature"],
               "seed": llm["seed"], "price_per_mtok_input": PRICE_IN, "price_per_mtok_output": PRICE_OUT}
    cfg = merge(DEFAULTS, {
        "run_dir": RUN_DIR,
        "data": {"n_pairs": len(samples) // 2, "seed": cfg7.get("data", {}).get("seed", 42)},
        "llm": llm,
        "experiment": {"conditions": exp7.get("conditions", ["A", "B", "C", "D", "Bp", "Cs"]), "runs": 1,
                       "workers": 1 if a.fake else 4, "max_prompt_tokens": exp7.get("max_prompt_tokens", 8000),
                       "max_cost_usd": a.cap if a.cap is not None else 1e9},   # set after the estimate
        "evaluation": {k: v for k, v in cfg7.get("evaluation", {}).items() if k not in ("use_runs", "results_dir")},
    })
    os.makedirs(RUN_DIR, exist_ok=True)
    for fname in REQUIRED[:2] + OPTIONAL:
        src, dst = os.path.join(INPUTS, fname), os.path.join(RUN_DIR, fname)
        if not os.path.exists(src):
            continue
        if os.path.exists(dst):
            if sha(src) != sha(dst):
                fail(f"{os.path.relpath(dst, HERE)} differs from inputs/{fname}. The run folder belongs to "
                     "different inputs: move that run folder away and start again.")
        else:
            shutil.copy2(src, dst)
    say(f"      ok: folder runs/{name}; model {llm['model']}, conditions {cfg['experiment']['conditions']}, 1 run")

    if not a.fake and not a.estimate_only and not os.environ.get("OPENAI_API_KEY"):
        fail("the OPENAI_API_KEY environment variable is not set. See README_GPT41MINI.md, step 3.")

    r = ExperimentRunner(cfg)

    # ---- 3. cost estimate and confirmation
    say("\n[3/6] Estimating the cost (no API calls) ...")
    est = r.estimate()
    total = est["total"]["est_cost_usd"]
    out_path = os.path.join(RUN_DIR, "raw_outputs.jsonl")
    spent = sum(d.get("cost_usd", 0) or 0 for d in read_jsonl(out_path) if not d.get("cached")) \
        if os.path.exists(out_path) else 0.0
    cap = a.cap if a.cap is not None else max(1.0, round(2 * total, 2))
    cfg["experiment"]["max_cost_usd"] = cap
    with open(os.path.join(RUN_DIR, f"config_{name}.yaml"), "w", encoding="utf8") as f:
        yaml.safe_dump(cfg, f, sort_keys=False)
    say(f"      estimated total: about ${total:.2f} for {est['total']['calls']} calls "
        f"(already spent in earlier attempts: ${spent:.2f}); spending stops at ${cap:.2f}")
    if total > cap:
        fail(f"the estimate (${total:.2f}) is above the cap (${cap:.2f}). Raise --cap only if you have the credit.")
    if a.estimate_only:
        say("\nEstimate only: nothing was sent to OpenAI.")
        return
    if not a.yes:
        if input("      Start? This uses your OpenAI credit. Type yes: ").strip().lower() != "yes":
            fail("not started (you did not type yes).")

    # ---- 4. five test calls
    say("\n[4/6] Five test calls ...")
    r.check_llm(n=4)

    # ---- 5. the run
    say("\n[5/6] Full run (about 30-60 minutes; safe to stop and restart) ...")
    r.run()
    rows = [d for d in read_jsonl(out_path) if not d.get("error")]
    expected = len(samples) * len(cfg["experiment"]["conditions"])
    done = len({(d["sample_id"], d["condition"]) for d in rows})
    if done < expected:
        fail(f"{done} of {expected} calls finished. Run the same command again to continue "
             "(nothing is repeated). If the cost cap stopped it, see README_GPT41MINI.md.")

    # ---- 6. evaluation and packing
    say("\n[6/6] Evaluating and packing the results ...")
    ev = Evaluator(cfg)
    ev.evaluate()
    zip_base = os.path.join(HERE, f"{name}_results")
    shutil.make_archive(zip_base, "zip", root_dir=os.path.join(HERE, "runs"), base_dir=name)
    say("\n" + open(os.path.join(ev.out, "SUMMARY.md"), encoding="utf8").read())
    say(f"DONE. Send this file back: {zip_base}.zip")


if __name__ == "__main__":
    main()
