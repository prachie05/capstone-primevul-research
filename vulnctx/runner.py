"""ExperimentRunner: drives the stages. Every stage writes its output to the run
directory and can be re-run safely (finished work is skipped).

  sample   -> manifest.jsonl (+ manifest_dev.jsonl), sampling_stats.json
  prepare  -> prepared.jsonl (context, findings, controls), sa_raw/, coverage.json
  run      -> raw_outputs[_dev].jsonl, prompts.jsonl, llm_cache.jsonl
  evaluate -> results/ (see evaluate.py)
"""
from __future__ import annotations

import json
import os
import platform
import random
import sys
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import CancelledError, ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

from . import cparse
from .context import ContextBuilder, Context
from .data import Sample, build_pairs, ensure_newline, flatten, load_manifest, read_jsonl, stratified_sample, write_jsonl
from .llm import QuotaExhausted, ResponseCache, make_client
from .parse import parse_response
from .prompts import CONDITIONS, SCHEMA_VERSION, PromptComposer, truncate_to_tokens
from .repo import SourceFetcher
from .static_analysis import EvidenceCollector, Finding, make_analyzers


class CapReached(Exception):
    """The spending cap was reached; the run stops before the next paid call."""


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


class ExperimentRunner:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.dir = cfg["run_dir"]
        os.makedirs(self.dir, exist_ok=True)

    def p(self, *parts: str) -> str:
        return os.path.join(self.dir, *parts)

    # ================================================================== sample
    def sample(self) -> None:
        dc = self.cfg["data"]
        records = read_jsonl(dc["primevul_file"])
        pairs, stats = build_pairs(records, dc.get("strip_comments", True), dc.get("max_func_tokens", 3000))
        chosen = stratified_sample(pairs, dc["n_pairs"], dc.get("seed", 42))
        write_jsonl(self.p("manifest.jsonl"), [s.to_dict() for s in flatten(chosen)])
        stats.update({"source_file": dc["primevul_file"], "records": len(records), "selected_pairs": len(chosen)})
        if dc.get("dev_file") and dc.get("dev_pairs", 0) > 0:
            dev_pairs, dstats = build_pairs(read_jsonl(dc["dev_file"]), dc.get("strip_comments", True),
                                            dc.get("max_func_tokens", 3000))
            test_ids = {p[0].pair_id for p in chosen}
            dev = stratified_sample(dev_pairs, dc["dev_pairs"], dc.get("seed", 42) + 1, exclude_pair_ids=test_ids)
            write_jsonl(self.p("manifest_dev.jsonl"), [s.to_dict() for s in flatten(dev)])
            stats["dev"] = {**dstats, "selected_pairs": len(dev)}
        with open(self.p("sampling_stats.json"), "w") as f:
            json.dump(stats, f, indent=2)
        log(f"sample: {len(chosen)} pairs ({2 * len(chosen)} functions) -> manifest.jsonl; stats {stats}")

    # ================================================================== prepare
    def _manifest(self, split: str) -> List[Sample]:
        path = self.p("manifest.jsonl" if split == "test" else "manifest_dev.jsonl")
        if not os.path.exists(path):
            raise SystemExit(f"{path} not found: run the 'sample' stage first")
        return load_manifest(path)

    def prepare(self, split: str = "test") -> None:
        samples = self._manifest(split)
        out_path = self.p("prepared.jsonl" if split == "test" else "prepared_dev.jsonl")
        done: Dict[str, dict] = {}
        if os.path.exists(out_path):
            done = {d["id"]: d for d in read_jsonl(out_path)}
        sc, cc, ac = self.cfg["source"], self.cfg["context"], self.cfg["static_analysis"]
        fetcher = SourceFetcher(sc.get("cache_dir", "cache"), sc.get("method", "auto"))
        builder = ContextBuilder(cc.get("max_tokens", 1500), cc.get("backend", "auto"), cc.get("priority"),
                                 self.cfg["data"].get("strip_comments", True))
        collector = EvidenceCollector(make_analyzers(ac.get("tools", ["cppcheck", "flawfinder", "semgrep"]),
                                                     ac.get("semgrep_config", "p/c")),
                                      self.p("sa_raw"), ac.get("max_findings", 15), ac.get("timeout", 300))
        tools = collector.tool_status()
        log(f"prepare[{split}]: {len(samples)} samples, {len(done)} already done; analysers: {tools}; "
            f"tree-sitter: {'yes' if cparse.tree_sitter_available() else 'NO (regex fallback)'}")
        todo = [s for s in samples if s.id not in done]
        by_pair = defaultdict(list)
        for s in samples:
            by_pair[s.pair_id].append(s)
        partner = {s.id: next(o for o in by_pair[s.pair_id] if o.id != s.id) for s in samples}
        lock = threading.Lock()

        def work(s: Sample) -> dict:
            fr = fetcher.fetch(s)
            match = None
            if fr.text:
                # Guard against the wrong version, which would leak the fix into the context:
                # the function in the fetched file must be closer to this sample's code than to
                # the other version of the pair.
                import difflib
                loc = cparse.locate_function(cparse.strip_comments(fr.text), s.code, s.func_name)
                norm = lambda t: [l.strip() for l in cparse.strip_comments(t).split("\n") if l.strip()]
                if loc is not None:
                    found = norm(loc.text)
                    own = difflib.SequenceMatcher(None, found, norm(s.code)).ratio()
                    other = difflib.SequenceMatcher(None, found, norm(partner[s.id].code)).ratio()
                    match = round(own, 3)
                    ok = own >= self.cfg["source"].get("min_source_match", 0.9) and (own > other or found == norm(s.code))
                else:
                    match, ok = 0.0, False
                if not ok:
                    fr.text, fr.status = None, f"version-mismatch:{match}"
            ctx = builder.extract(s, fr.text)
            findings, sa_status = collector.collect(s, fr.text)
            return {"id": s.id, "fetch_status": fr.status, "source_path": fr.path, "source_match": match,
                    "context": ctx.to_dict(), "context_text": ctx.render(),
                    "findings": [f.to_dict() for f in findings], "sa_status": sa_status}

        ensure_newline(out_path)
        with open(out_path, "a", encoding="utf8") as out, \
                ThreadPoolExecutor(max_workers=self.cfg["source"].get("workers", 4)) as ex:
            futs = {ex.submit(work, s): s for s in todo}
            for i, fut in enumerate(as_completed(futs), 1):
                row = fut.result()
                with lock:
                    out.write(json.dumps(row, ensure_ascii=False) + "\n")
                    out.flush()
                    done[row["id"]] = row
                if i % 25 == 0 or i == len(todo):
                    log(f"prepare: {i}/{len(todo)}")
        self._make_controls(samples, done, out_path)
        cov = self._coverage(samples, done)
        cov["tools"] = tools
        cov["context_backend"] = "tree-sitter" if cparse.tree_sitter_available() else "regex"
        with open(self.p("coverage.json" if split == "test" else "coverage_dev.json"), "w") as f:
            json.dump(cov, f, indent=2)
        log(f"prepare: coverage {json.dumps(cov)}")

    def _make_controls(self, samples: List[Sample], prep: Dict[str, dict], out_path: str) -> None:
        """Placebo context and shuffled evidence, fixed once with a seed."""
        rng = random.Random(self.cfg["data"].get("seed", 42) + 99)
        by_id = {s.id: s for s in samples}
        ids = [s.id for s in samples]
        for s in samples:
            row = prep[s.id]
            # ---- placebo context: same size as the real one, from other functions
            target = cparse.approx_tokens(row["context_text"]) if row["context_text"].strip() else 0
            text = ""
            if target > 0:
                donors = [i for i in ids if by_id[i].pair_id != s.pair_id and prep[i]["context_text"].strip()]
                rng.shuffle(donors)
                diff_proj = [i for i in donors if by_id[i].project != s.project]
                donors = diff_proj + [i for i in donors if i not in set(diff_proj)]
                chunks = []
                for d in donors:
                    chunks.append(prep[d]["context_text"])
                    if cparse.approx_tokens("\n\n".join(chunks)) >= target:
                        break
                text = truncate_to_tokens("\n\n".join(chunks), target)
            row["placebo_context_text"] = text
            # ---- shuffled evidence: same number of findings, from other functions
            k = len(row["findings"])
            shuffled: List[dict] = []
            if k > 0:
                n_lines = s.code.count("\n") + 1
                donors = [i for i in ids if by_id[i].pair_id != s.pair_id and prep[i]["findings"]]
                rng.shuffle(donors)
                for d in donors:
                    for f in prep[d]["findings"]:
                        g = dict(f)
                        g["line"] = (int(f["line"]) - 1) % n_lines + 1
                        shuffled.append(g)
                        if len(shuffled) == k:
                            break
                    if len(shuffled) == k:
                        break
            row["shuffled_findings"] = shuffled
        write_jsonl(out_path, [prep[s.id] for s in samples])

    @staticmethod
    def _coverage(samples: List[Sample], prep: Dict[str, dict]) -> dict:
        n = len(samples)
        fetch = Counter(prep[s.id]["fetch_status"].split(":")[0] for s in samples)
        ctx_status = Counter(prep[s.id]["context"]["status"] for s in samples)
        has_ctx = sum(1 for s in samples if prep[s.id]["context_text"].strip())
        has_find = sum(1 for s in samples if prep[s.id]["findings"])
        has_find_v = sum(1 for s in samples if s.label and prep[s.id]["findings"])
        has_find_p = sum(1 for s in samples if not s.label and prep[s.id]["findings"])
        scope = Counter(prep[s.id]["sa_status"].get("scope", "?") for s in samples)
        ctx_tokens = [prep[s.id]["context"]["tokens"] for s in samples]
        return {"samples": n, "fetch_status": dict(fetch), "context_status": dict(ctx_status),
                "with_context": has_ctx, "with_findings": has_find,
                "with_findings_vulnerable": has_find_v, "with_findings_patched": has_find_p,
                "analysis_scope": dict(scope),
                "mean_context_tokens": round(sum(ctx_tokens) / max(n, 1), 1)}

    # ================================================================== run
    def run(self, split: str = "test", limit: Optional[int] = None) -> None:
        ec = self.cfg["experiment"]
        samples = self._manifest(split)
        if limit:
            pair_ids = list(dict.fromkeys(s.pair_id for s in samples))[:limit]
            samples = [s for s in samples if s.pair_id in set(pair_ids)]
        prep_path = self.p("prepared.jsonl" if split == "test" else "prepared_dev.jsonl")
        if not os.path.exists(prep_path):
            raise SystemExit(f"{prep_path} not found: run the 'prepare' stage first")
        prep = {d["id"]: d for d in read_jsonl(prep_path)}
        missing = [s.id for s in samples if s.id not in prep]
        if missing:
            raise SystemExit(f"{len(missing)} samples not prepared (e.g. {missing[:3]}): run 'prepare' again")
        client = make_client(self.cfg["llm"])
        cache = ResponseCache(self.p("llm_cache.jsonl"))
        composer = PromptComposer(ec.get("max_prompt_tokens", 8000))
        out_path = self.p("raw_outputs.jsonl" if split == "test" else "raw_outputs_dev.jsonl")
        done = set()
        if os.path.exists(out_path):
            for d in read_jsonl(out_path):
                if not d.get("error"):
                    done.add((d["sample_id"], d["condition"], d["run"]))
        conds = [CONDITIONS[c] for c in ec.get("conditions", ["A", "B", "C", "D"])]
        runs = ec.get("runs", 3)
        # run 0 of every condition first, sample by sample: if the run stops early, all conditions
        # still cover the same samples, so a partial run can already be evaluated
        jobs = [(s, c, r) for r in range(runs) for s in samples for c in conds if (s.id, c.name, r) not in done]
        self._write_run_info(client, split)
        log(f"run[{split}]: {len(jobs)} calls to make ({len(done)} done) with {client.model}; "
            f"conditions {[c.name for c in conds]} x {runs} runs x {len(samples)} samples")
        known_prompts = set()
        prompts_path = self.p("prompts.jsonl")
        if os.path.exists(prompts_path):
            known_prompts = {d["hash"] for d in read_jsonl(prompts_path)}
        lock = threading.Lock()
        pr = self.cfg["llm"]
        price_in, price_out = pr.get("price_per_mtok_input", 0.0), pr.get("price_per_mtok_output", 0.0)

        # hard spending cap (paid APIs): checked right before every paid call, so the overshoot is at
        # most the calls already in flight; money spent in earlier sessions counts too
        cap = ec.get("max_cost_usd")
        money = {"spent": 0.0, "reserved": 0.0}
        if os.path.exists(out_path):
            money["spent"] = sum(d.get("cost_usd", 0) or 0 for d in read_jsonl(out_path) if not d.get("cached"))

        def work(job):
            s, cond, r = job
            row = prep[s.id]
            ctx_text = row["placebo_context_text"] if cond.context_source == "placebo" else row["context_text"]
            fsrc = row["shuffled_findings"] if cond.evidence_source == "shuffled" else row["findings"]
            findings = [Finding.from_dict(f) for f in fsrc]
            prompt = composer.compose(s.code, cond, ctx_text, findings)
            shrunk = False
            while not composer.within_budget(prompt) and cond.use_context and ctx_text:
                ctx_text = truncate_to_tokens(ctx_text, int(cparse.approx_tokens(ctx_text) * 0.8))
                prompt = composer.compose(s.code, cond, ctx_text, findings)
                shrunk = True
            key = ResponseCache.key(client, prompt.hash, r)
            resp = cache.get(key)
            if resp is None:
                # reserve this call's worst-case cost first (prompt with a 30% tokenizer margin, plus the
                # full answer limit), so parallel calls can never push the total past the cap
                worst = (prompt.approx_tokens * 1.3) / 1e6 * price_in + \
                    self.cfg["llm"].get("max_tokens", 512) / 1e6 * price_out
                with lock:
                    if cap is not None and money["spent"] + money["reserved"] + worst > cap:
                        raise CapReached(f"cost cap reached: ${money['spent']:.2f} spent, cap ${cap:.2f}")
                    money["reserved"] += worst
                try:
                    resp = client.query(prompt.messages, run_idx=r)
                finally:
                    with lock:
                        money["reserved"] -= worst
                cache.put(key, resp)
                with lock:
                    money["spent"] += resp.input_tokens / 1e6 * price_in + resp.output_tokens / 1e6 * price_out
            pred = parse_response(resp.text, s.code.count("\n") + 1)
            cost = resp.input_tokens / 1e6 * price_in + resp.output_tokens / 1e6 * price_out
            return prompt, {
                "sample_id": s.id, "pair_id": s.pair_id, "condition": cond.name, "run": r,
                "prompt_hash": prompt.hash, "prompt_tokens_est": prompt.approx_tokens,
                "context_tokens": prompt.context_tokens, "evidence_count": prompt.evidence_count,
                "context_shrunk": shrunk, "response": resp.text, "error": resp.error,
                "input_tokens": resp.input_tokens, "output_tokens": resp.output_tokens,
                "latency_s": round(resp.latency_s, 3), "cost_usd": cost, "cached": resp.cached,
                "model": client.model, "schema": SCHEMA_VERSION, **{f"pred_{k}": v for k, v in pred.to_dict().items()},
            }

        errors = 0
        t0 = time.time()
        stopped = None
        if cap is not None and money["spent"] >= cap:
            log(f"run: cost cap reached already (${money['spent']:.2f} of ${cap:.2f}); nothing sent")
            return
        if cap is not None:
            log(f"run: cost cap ${cap:.2f}, already spent ${money['spent']:.2f}")
        ensure_newline(out_path)
        ensure_newline(prompts_path)
        with open(out_path, "a", encoding="utf8") as out, open(prompts_path, "a", encoding="utf8") as pf, \
                ThreadPoolExecutor(max_workers=ec.get("workers", 4)) as ex:
            futs = [ex.submit(work, j) for j in jobs]
            for i, fut in enumerate(as_completed(futs), 1):
                try:
                    prompt, row = fut.result()
                except CancelledError:
                    continue
                except (QuotaExhausted, CapReached) as e:
                    stopped = str(e)
                    for f in futs:
                        f.cancel()
                    continue
                with lock:
                    if prompt.hash not in known_prompts:
                        known_prompts.add(prompt.hash)
                        pf.write(json.dumps({"hash": prompt.hash, "condition": prompt.condition,
                                             "system": prompt.system, "user": prompt.user}) + "\n")
                    out.write(json.dumps(row, ensure_ascii=False) + "\n")
                    out.flush()
                    errors += bool(row["error"])
                if i % 50 == 0 or i == len(jobs):
                    rate = i / max(time.time() - t0, 1e-6)
                    log(f"run: {i}/{len(jobs)} ({rate:.1f}/s, {errors} API errors)")
        if cap is not None:
            log(f"run: spent ${money['spent']:.2f} in total on this run folder (cap ${cap:.2f})")
        if stopped:
            log(f"run: STOPPED: {stopped[:200]}")
            log("run: everything finished so far is saved; run the same command again to continue")
        if errors:
            log(f"run: {errors} calls failed and were not cached; run the stage again to retry them")

    def estimate(self, split: str = "test") -> dict:
        """Builds every prompt without calling the model and estimates tokens and cost."""
        ec, pr = self.cfg["experiment"], self.cfg["llm"]
        samples = self._manifest(split)
        prep = {d["id"]: d for d in read_jsonl(self.p("prepared.jsonl" if split == "test" else "prepared_dev.jsonl"))}
        composer = PromptComposer(ec.get("max_prompt_tokens", 8000))
        runs = ec.get("runs", 3)
        out_tok = pr.get("max_tokens", 512) * 0.4          # answers are usually well under the cap
        per = {}
        for c in ec.get("conditions", ["A", "B", "C", "D"]):
            cond = CONDITIONS[c]
            toks = []
            for s in samples:
                row = prep[s.id]
                ctx = row["placebo_context_text"] if cond.context_source == "placebo" else row["context_text"]
                fs = row["shuffled_findings"] if cond.evidence_source == "shuffled" else row["findings"]
                toks.append(composer.compose(s.code, cond, ctx, [Finding.from_dict(f) for f in fs]).approx_tokens)
            calls = len(samples) * runs
            cost = calls * (sum(toks) / len(toks) / 1e6 * pr.get("price_per_mtok_input", 0)
                            + out_tok / 1e6 * pr.get("price_per_mtok_output", 0))
            per[c] = {"calls": calls, "mean_input_tokens": round(sum(toks) / len(toks)), "max_input_tokens": max(toks),
                      "est_cost_usd": round(cost, 2)}
        total = {"calls": sum(v["calls"] for v in per.values()),
                 "est_cost_usd": round(sum(v["est_cost_usd"] for v in per.values()), 2)}
        log(f"estimate[{split}]: {json.dumps(per)}")
        log(f"estimate[{split}]: TOTAL {total} (input tokens are approximate; output assumed "
            f"{int(out_tok)} tokens per call)")
        return {"per_condition": per, "total": total}

    def check_llm(self, n: int = 4) -> None:
        """Sends a few real prompts (no dataset needed): checks the model answers valid JSON and
        measures time per call, then projects how long the full run will take."""
        from .toy import BUGS
        code = BUGS["strcpy"][1].format(p="demo", P="DEMO")
        ctx = "#define DEMO_MAX_NAME 32\n\ntypedef struct demo_record {\n    char name[DEMO_MAX_NAME];\n} demo_record_t;"
        fs = [Finding("flawfinder", "strcpy", 6, "high", "CWE-120", "Does not check for buffer overflows")]
        client = make_client(self.cfg["llm"])
        composer = PromptComposer(self.cfg["experiment"].get("max_prompt_tokens", 8000))
        times, ok = [], 0
        log(f"check-llm: {client.model} ({type(client).__name__}); first call also loads the model")
        for i in range(n + 1):
            cond = CONDITIONS["ABCD"[i % 4]]
            prompt = composer.compose(code, cond, ctx, fs)
            t = time.time()
            resp = client.query(prompt.messages, run_idx=i)
            dt = time.time() - t
            if resp.error:
                raise SystemExit(f"check-llm: call failed: {resp.error}")
            pred = parse_response(resp.text, code.count("\n") + 1)
            log(f"check-llm: condition {cond.name}: {dt:.1f}s, {resp.input_tokens} in / {resp.output_tokens} out "
                f"tokens, parsed={pred.parse_ok}, vulnerable={pred.label}, cwe={pred.cwe}, lines={pred.lines}")
            if i > 0:                 # skip the warm-up call
                times.append(dt)
                ok += pred.parse_ok
        per = sum(times) / len(times)
        dc, ec = self.cfg["data"], self.cfg["experiment"]
        calls = 2 * dc["n_pairs"] * len(ec["conditions"]) * ec["runs"]
        workers = max(1, ec.get("workers", 1))
        log(f"check-llm: {ok}/{len(times)} valid answers, {per:.1f}s per call on this small prompt")
        log(f"check-llm: full run = {calls} calls; at this speed about {calls * per / 3600 / workers:.1f} h "
            f"with {workers} parallel worker(s) (real prompts are longer, so allow 1.5-2x)")

    def _write_run_info(self, client, split) -> None:
        import importlib.metadata as md
        pk = {}
        for name in ("pandas", "numpy", "scipy", "matplotlib", "requests", "tree-sitter", "tree-sitter-c",
                     "tree-sitter-cpp", "pyyaml"):
            try:
                pk[name] = md.version(name)
            except md.PackageNotFoundError:
                pk[name] = None
        info = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "split": split, "python": sys.version,
                "platform": platform.platform(), "packages": pk, "llm_settings": json.loads(client.settings_key()),
                "schema": SCHEMA_VERSION, "config": self.cfg}
        with open(self.p(f"run_info_{split}_{time.strftime('%Y%m%d_%H%M%S')}.json"), "w") as f:
            json.dump(info, f, indent=2, default=str)
