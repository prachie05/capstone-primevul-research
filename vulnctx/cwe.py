"""CWE normalisation and the CWE-family matching policy.

The family policy is fixed BEFORE any run (it is part of the frozen protocol).
Families group CWEs that a security reviewer would consider the same weakness class
for C/C++; they follow the CWE-1000 research view's main branches, flattened.
To use the official hierarchy instead, pass a MITRE CWE CSV to `load_mitre_csv`.
"""
from __future__ import annotations

import csv
import re
from typing import Dict, Iterable, List, Optional

UNKNOWN_CWES = {"NVD-CWE-OTHER", "NVD-CWE-NOINFO", "CWE-OTHER", "CWE-NOINFO", ""}

_FAMILIES: Dict[str, List[int]] = {
    "memory-bounds": [118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 129, 131, 170, 193,
                      466, 786, 787, 788, 805, 806, 823, 1284],
    "numeric": [128, 189, 190, 191, 192, 194, 195, 196, 197, 369, 681, 682, 1335, 1339],
    "null-pointer": [476, 690],
    "memory-lifecycle": [415, 416, 672, 761, 762, 763, 825, 590],
    "resource-leak": [401, 404, 459, 772, 775, 911],
    "resource-exhaustion": [400, 674, 770, 789, 834, 835],
    "initialisation": [457, 665, 824, 908, 909],
    "concurrency": [362, 364, 366, 367, 662, 667, 833],
    "input-validation": [20, 1287, 241],
    "information-exposure": [200, 203, 209, 212, 532, 922],
    "access-control": [250, 264, 269, 284, 285, 287, 732, 862, 863],
    "path": [22, 23, 59],
    "injection": [74, 77, 78, 79, 89, 94, 134],
    "crypto": [295, 310, 311, 320, 326, 327, 330, 347],
    "error-handling": [252, 253, 703, 754, 755],
    "type-confusion": [704, 843],
}

FAMILY_OF: Dict[str, str] = {}
for fam, ids in _FAMILIES.items():
    for i in ids:
        FAMILY_OF[f"CWE-{i}"] = fam


def normalize_cwe(value) -> Optional[str]:
    """'CWE 787: Out-of-bounds Write' -> 'CWE-787'; unknown/empty -> None."""
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        for v in value:
            n = normalize_cwe(v)
            if n:
                return n
        return None
    s = str(value).strip().upper()
    if s in UNKNOWN_CWES or s in {"NONE", "NULL", "N/A"}:
        return None
    m = re.search(r"CWE[\s_-]*(\d+)", s)
    if m:
        return f"CWE-{int(m.group(1))}"
    m = re.fullmatch(r"\d+", s)
    if m:
        return f"CWE-{int(s)}"
    return None


def normalize_cwe_list(values) -> List[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = re.split(r"[,;]", values) if "," in values or ";" in values else [values]
    out = []
    for v in values:
        n = normalize_cwe(v)
        if n and n not in out:
            out.append(n)
    return out


def family(cwe: Optional[str]) -> str:
    if not cwe:
        return "unknown"
    return FAMILY_OF.get(cwe, "other")


def exact_match(pred: Optional[str], gold: Iterable[str]) -> bool:
    return pred is not None and pred in set(gold)


def family_match(pred: Optional[str], gold: Iterable[str]) -> bool:
    if pred is None:
        return False
    gold = list(gold)
    if pred in gold:
        return True
    pf = family(pred)
    return pf not in ("other", "unknown") and any(family(g) == pf for g in gold)


def load_mitre_csv(path: str, depth: int = 2) -> None:
    """Optional: replace the built-in families with ancestors from the MITRE research
    view CSV (cwec 1000.csv). Each CWE's family becomes its ancestor `depth` levels
    below the top. Call once before evaluation and record it in the protocol."""
    parent: Dict[str, str] = {}
    with open(path, newline="", encoding="utf8") as f:
        for row in csv.DictReader(f):
            cid = f"CWE-{row['CWE-ID']}"
            rel = row.get("Related Weaknesses", "") or ""
            m = re.search(r"NATURE:ChildOf:CWE ID:(\d+):VIEW ID:1000", rel)
            if m:
                parent[cid] = f"CWE-{m.group(1)}"

    def chain(c):
        seq = [c]
        while seq[-1] in parent and len(seq) < 20:
            seq.append(parent[seq[-1]])
        return seq[::-1]

    FAMILY_OF.clear()
    for c in parent:
        ch = chain(c)
        FAMILY_OF[c] = ch[min(depth, len(ch)) - 1]
