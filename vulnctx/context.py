"""Module 2: program context extraction (Conditions B and D).

Context is INTRA-FILE: callers, callees, types, macros and globals that the function
uses, found in the source file that contains it, at the same version as the function
(parent of the fix commit for vulnerable samples, the fix commit for patched ones).
Cross-file resolution is out of scope for this phase.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

from . import cparse
from .data import Sample

CATEGORIES = ["macros", "types", "globals", "callees", "callers"]


@dataclass
class Context:
    callers: List[str] = field(default_factory=list)
    callees: List[str] = field(default_factory=list)
    types: List[str] = field(default_factory=list)
    macros: List[str] = field(default_factory=list)
    globals: List[str] = field(default_factory=list)
    tokens: int = 0
    status: str = "ok"              # ok | no-source | function-not-found | empty
    backend: str = ""
    found: Dict[str, int] = field(default_factory=dict)       # candidates per category
    truncated: Dict[str, int] = field(default_factory=dict)   # reduced to signature
    dropped: Dict[str, int] = field(default_factory=dict)     # left out (budget)

    def is_empty(self) -> bool:
        return not any(getattr(self, c) for c in CATEGORIES)

    def render(self) -> str:
        titles = {
            "macros": "Macros used by the function",
            "types": "Type definitions used by the function",
            "globals": "Global variables used by the function",
            "callees": "Functions called by the function (definitions from the same file)",
            "callers": "Functions in the same file that call this function",
        }
        parts = []
        for c in CATEGORIES:
            items = getattr(self, c)
            if items:
                parts.append(f"### {titles[c]}\n" + "\n\n".join(items))
        return "\n\n".join(parts)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Context":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


class ContextBuilder:
    def __init__(self, max_tokens: int = 1500, backend: str = "auto",
                 priority: Optional[List[str]] = None, strip_comments: bool = True):
        self.max_tokens = max_tokens
        self.backend = backend
        self.priority = priority or CATEGORIES
        self.strip_comments = strip_comments

    def extract(self, sample: Sample, file_text: Optional[str]) -> Context:
        if not file_text:
            return Context(status="no-source")
        text = cparse.strip_comments(file_text) if self.strip_comments else file_text
        structure = cparse.parse_file(text, sample.language, self.backend)
        name = sample.func_name or cparse.function_name(sample.code)
        own = cparse.locate_function(text, sample.code, name, structure)
        if own is None:
            return Context(status="function-not-found", backend=structure.backend)
        own_span = (own.start_line, own.end_line)

        used = cparse.identifiers(sample.code)
        calls = cparse.called_names(sample.code, exclude=name)
        # one extra hop: macros/types that the used types, globals and macros themselves need
        # (e.g. the array-size macro inside a struct the function writes to)
        by_name = {}
        for d in structure.definitions:
            if d.kind in ("type", "global", "macro"):
                for nm in d.names:
                    by_name.setdefault(nm, d)
        for nm in list(used):
            d = by_name.get(nm)
            if d is not None:
                used |= {t for t in cparse.identifiers(d.text)
                         if t in by_name and by_name[t].kind in ("type", "macro")}

        def is_self(d: cparse.Definition) -> bool:
            return d.kind == "function" and (d.start_line, d.end_line) == own_span or \
                (d.kind == "function" and d.start_line <= own_span[0] <= d.end_line)

        cands: Dict[str, List[tuple]] = {c: [] for c in CATEGORIES}   # (full, signature)
        seen_fn = set()
        for d in structure.definitions:
            if d.kind == "macro" and d.names[0] in used and d.names[0] != name:
                cands["macros"].append((d.text, None))
            elif d.kind == "type" and any(n in used for n in d.names):
                cands["types"].append((d.text, None))
            elif d.kind == "global" and any(n in used for n in d.names):
                cands["globals"].append((d.text, None))
            elif d.kind == "function" and not is_self(d):
                if d.names[0] in calls and d.names[0] not in seen_fn:
                    seen_fn.add(d.names[0])
                    cands["callees"].append((d.text, d.header + " { /* body omitted (budget) */ }"))
                elif name and name in d.calls:
                    cands["callers"].append((d.text, d.header + " { /* body omitted (budget) */ }"))
        # callees declared but not defined in this file: keep the prototype
        defined = {d.names[0] for d in structure.by_kind("function")}
        for d in structure.by_kind("prototype"):
            nm = d.names[0]
            if nm in calls and nm not in defined and nm not in seen_fn:
                seen_fn.add(nm)
                cands["callees"].append((d.text, None))

        ctx = Context(backend=structure.backend,
                      found={c: len(v) for c, v in cands.items()},
                      truncated={c: 0 for c in CATEGORIES}, dropped={c: 0 for c in CATEGORIES})
        budget = self.max_tokens
        header_cost = 15          # the "### ..." section title added by render()
        for cat in self.priority:
            if cands[cat]:
                budget -= header_cost
            for full, sig in cands[cat]:
                t = cparse.approx_tokens(full) + 2
                if t <= budget:
                    getattr(ctx, cat).append(full)
                    budget -= t
                elif sig is not None and cparse.approx_tokens(sig) + 2 <= budget:
                    getattr(ctx, cat).append(sig)
                    budget -= cparse.approx_tokens(sig) + 2
                    ctx.truncated[cat] += 1
                else:
                    ctx.dropped[cat] += 1
        for cat in self.priority:
            if cands[cat] and not getattr(ctx, cat):
                budget += header_cost         # nothing of this category made it in
        ctx.tokens = cparse.approx_tokens(ctx.render())
        if ctx.is_empty():
            ctx.status = "empty"
        return ctx
