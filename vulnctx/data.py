"""Module 1: PrimeVul loading, vulnerable/patched pairing, ground-truth lines, sampling.

PrimeVul records (JSONL) carry at least: idx, project, commit_id, project_url,
file_name, func, target (1 = vulnerable / pre-fix, 0 = patched / post-fix), cwe, cve.
The paired files (e.g. primevul_test_paired.jsonl) hold both versions of each
function changed by a fix commit. We pair them again ourselves so that the same
code also works on the unpaired files.
"""
from __future__ import annotations

import difflib
import json
import random
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from . import cparse, cwe as cwe_mod


@dataclass
class Sample:
    id: str
    pair_id: str
    version: str               # "vuln" (pre-fix) or "patched" (post-fix)
    label: bool                # True = vulnerable
    code: str                  # function as shown to the model (comments stripped if configured)
    cwes: List[str]            # ground-truth CWEs (vulnerable sample only; [] for patched)
    project: str
    project_url: str
    commit_id: str             # the fix commit; vulnerable code lives in its parent
    file_name: str
    func_name: Optional[str]
    gt_lines: List[int] = field(default_factory=list)   # vulnerable lines (1-based), vuln only
    cve: str = ""
    language: str = "c"

    @property
    def cwe(self) -> Optional[str]:
        return self.cwes[0] if self.cwes else None

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Sample":
        fields = {k: d[k] for k in cls.__dataclass_fields__ if k in d}
        return cls(**fields)


def read_jsonl(path: str) -> List[dict]:
    """Reads JSONL, skipping lines cut off by a crash or a lost Colab session (they are
    ended with a newline before the next append, so they can sit mid-file). Resumable
    stages simply redo the affected item."""
    rows, bad = [], 0
    with open(path, encoding="utf8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                bad += 1
    if bad:
        print(f"[warn] {path}: skipped {bad} incomplete line(s) from an interrupted write")
    return rows


def ensure_newline(path: str) -> None:
    """Before appending to a JSONL file: if an interrupted write left a partial last line,
    end it, so the next record starts on its own line (the partial one is then skipped)."""
    import os
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            last = f.read(1)
        if last != b"\n":
            with open(path, "a", encoding="utf8") as f:
                f.write("\n")


def write_jsonl(path: str, rows: Iterable[dict]) -> None:
    with open(path, "w", encoding="utf8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


# --------------------------------------------------------------------------- ground truth lines

def _norm_line(s: str) -> str:
    return re.sub(r"\s+", "", s)


def vulnerable_lines(vuln_code: str, patched_code: str) -> Tuple[List[int], str]:
    """Lines of the vulnerable function that the fix deleted or modified.

    Returns (lines, kind) where kind is 'modified' (lines found), 'insert-only'
    (the fix only adds code, e.g. a missing check: no line is 'the' vulnerable line,
    so these samples are excluded from line metrics) or 'identical'."""
    a = [_norm_line(l) for l in cparse.strip_comments(vuln_code).split("\n")]
    b = [_norm_line(l) for l in cparse.strip_comments(patched_code).split("\n")]
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    lines = []
    inserted = False
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("replace", "delete"):
            lines.extend(i + 1 for i in range(i1, i2) if a[i] != "")
        elif tag == "insert":
            if any(x != "" for x in b[j1:j2]):
                inserted = True
    if lines:
        return sorted(set(lines)), "modified"
    return [], ("insert-only" if inserted else "identical")


# --------------------------------------------------------------------------- loading and pairing

def _record_fields(r: dict) -> dict:
    return {
        "idx": str(r.get("idx", r.get("id", ""))),
        "project": r.get("project", "") or "",
        "commit_id": r.get("commit_id", r.get("commit", "")) or "",
        "project_url": r.get("project_url", "") or "",
        "file_name": r.get("file_name", r.get("file", "")) or "",
        "func": r.get("func", r.get("code", "")) or "",
        "target": int(r.get("target", r.get("label", 0))),
        "cwe": cwe_mod.normalize_cwe_list(r.get("cwe", r.get("cwes", []))),
        "cve": r.get("cve", "") or "",
    }


def build_pairs(records: List[dict], strip_comments: bool = True,
                max_func_tokens: int = 3000) -> Tuple[List[Tuple[Sample, Sample]], Dict[str, int]]:
    """Pair vulnerable and patched versions of the same function from the same fix commit."""
    stats: Counter = Counter()
    groups: Dict[tuple, List[dict]] = defaultdict(list)
    for raw in records:
        r = _record_fields(raw)
        name = cparse.function_name(r["func"])
        key = (r["project"], r["commit_id"], r["file_name"], name)
        groups[key].append(r)
    pairs = []
    for key, rows in groups.items():
        vulns = [r for r in rows if r["target"] == 1]
        pats = [r for r in rows if r["target"] == 0]
        if len(vulns) != 1 or len(pats) != 1:
            stats["dropped_unpairable"] += len(rows)
            continue
        v, p = vulns[0], pats[0]
        vcode = cparse.strip_comments(v["func"]) if strip_comments else v["func"]
        pcode = cparse.strip_comments(p["func"]) if strip_comments else p["func"]
        if cparse.approx_tokens(vcode) > max_func_tokens or cparse.approx_tokens(pcode) > max_func_tokens:
            stats["dropped_too_long"] += 1
            continue
        lines, kind = vulnerable_lines(v["func"], p["func"])
        if kind == "identical":
            stats["dropped_identical_after_normalisation"] += 1
            continue
        stats[f"gt_{kind}"] += 1
        pair_id = f"{v['idx']}_{p['idx']}"
        lang = cparse.guess_language(v["file_name"], v["func"])
        common = dict(pair_id=pair_id, project=v["project"], project_url=v["project_url"],
                      commit_id=v["commit_id"], file_name=v["file_name"], func_name=key[3],
                      cve=v["cve"], language=lang)
        sv = Sample(id=f"pv{v['idx']}", version="vuln", label=True, code=vcode,
                    cwes=v["cwe"] or p["cwe"], gt_lines=lines, **common)
        sp = Sample(id=f"pv{p['idx']}", version="patched", label=False, code=pcode,
                    cwes=[], gt_lines=[], **common)
        pairs.append((sv, sp))
    stats["pairs"] = len(pairs)
    return pairs, dict(stats)


def stratified_sample(pairs: List[Tuple[Sample, Sample]], n_pairs: int, seed: int,
                      exclude_pair_ids: Iterable[str] = ()) -> List[Tuple[Sample, Sample]]:
    """Proportional stratified sample of pairs by CWE family (largest remainder)."""
    excl = set(exclude_pair_ids)
    pool = sorted((p for p in pairs if p[0].pair_id not in excl), key=lambda p: p[0].pair_id)
    if n_pairs >= len(pool):
        return pool
    rng = random.Random(seed)
    strata: Dict[str, list] = defaultdict(list)
    for p in pool:
        strata[cwe_mod.family(p[0].cwe)].append(p)
    total = len(pool)
    quotas = {k: n_pairs * len(v) / total for k, v in strata.items()}
    alloc = {k: int(q) for k, q in quotas.items()}
    remaining = n_pairs - sum(alloc.values())
    for k in sorted(quotas, key=lambda k: (-(quotas[k] - alloc[k]), k))[:remaining]:
        alloc[k] += 1
    chosen = []
    for k in sorted(strata):
        items = strata[k][:]
        rng.shuffle(items)
        chosen.extend(items[:alloc[k]])
    chosen.sort(key=lambda p: p[0].pair_id)
    return chosen


def flatten(pairs: List[Tuple[Sample, Sample]]) -> List[Sample]:
    out = []
    for v, p in pairs:
        out.extend([v, p])
    return out


def load_manifest(path: str) -> List[Sample]:
    return [Sample.from_dict(d) for d in read_jsonl(path)]
