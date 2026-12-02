"""Parses the model's JSON answer into a Prediction. Never silently drops anything:
an answer that cannot be parsed is kept with parse_ok=False and counted per condition."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import List, Optional

from .cwe import normalize_cwe


@dataclass
class Prediction:
    label: Optional[bool]          # None = unparseable
    cwe: Optional[str] = None
    lines: List[int] = field(default_factory=list)
    confidence: Optional[float] = None
    explanation: str = ""
    parse_ok: bool = True
    parse_error: str = ""
    out_of_range_lines: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


def _extract_json(text: str) -> Optional[dict]:
    t = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", t, flags=re.S)
    candidates = [fence.group(1)] if fence else []
    start, end = t.find("{"), t.rfind("}")
    if start != -1 and end > start:
        candidates.append(t[start:end + 1])
    for c in candidates:
        for attempt in (c, re.sub(r",\s*([}\]])", r"\1", c)):   # tolerate trailing commas
            try:
                obj = json.loads(attempt)
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                continue
    return None


def _to_bool(v) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)) and v in (0, 1):
        return bool(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("true", "yes", "vulnerable", "1"):
            return True
        if s in ("false", "no", "not vulnerable", "benign", "safe", "0"):
            return False
    return None


def parse_response(text: str, n_lines: int) -> Prediction:
    obj = _extract_json(text or "")
    if obj is None:
        return Prediction(None, parse_ok=False, parse_error="no JSON object")
    label = _to_bool(obj.get("vulnerable", obj.get("is_vulnerable")))
    if label is None:
        return Prediction(None, parse_ok=False, parse_error="missing/invalid 'vulnerable'")
    cwe = normalize_cwe(obj.get("cwe")) if label else None
    raw_lines = obj.get("lines") or []
    if isinstance(raw_lines, (int, str)):
        raw_lines = [raw_lines]
    lines, oor = [], 0
    for x in raw_lines:
        try:
            v = int(str(x).strip().split("-")[0])
        except ValueError:
            oor += 1
            continue
        if 1 <= v <= n_lines:
            if v not in lines:
                lines.append(v)
        else:
            oor += 1
    if not label:
        lines = []
    conf = obj.get("confidence")
    try:
        conf = min(1.0, max(0.0, float(conf))) if conf is not None else None
    except (TypeError, ValueError):
        conf = None
    return Prediction(label, cwe, lines, conf, str(obj.get("explanation", ""))[:500],
                      out_of_range_lines=oor)
