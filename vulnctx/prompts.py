"""Module 4a: conditions and prompt construction.

Main 2 x 2 design (from the presentation):
  A  code only                B  code + program context
  C  code + static evidence   D  code + context + evidence
Control conditions (optional, recommended):
  Bp code + PLACEBO context: same-size context taken from a different function.
     B vs Bp tests whether the CONTENT of the context helps, not just prompt length.
  Cs code + SHUFFLED evidence: the same number of findings, taken from a different
     function. C vs Cs tests whether the model uses what the findings say.
The instructions, schema and decoding settings are identical in every condition;
only the information sections change.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, List, Optional

from . import cparse
from .static_analysis import Finding

SCHEMA_VERSION = "v1"


@dataclass(frozen=True)
class Condition:
    name: str
    use_context: bool
    use_evidence: bool
    context_source: str = "real"     # real | placebo
    evidence_source: str = "real"    # real | shuffled

    @property
    def is_control(self) -> bool:
        return self.context_source != "real" or self.evidence_source != "real"


CONDITIONS: Dict[str, Condition] = {
    "A": Condition("A", False, False),
    "B": Condition("B", True, False),
    "C": Condition("C", False, True),
    "D": Condition("D", True, True),
    "Bp": Condition("Bp", True, False, context_source="placebo"),
    "Cs": Condition("Cs", False, True, evidence_source="shuffled"),
}

SYSTEM_PROMPT = (
    "You are a security code reviewer. You analyse one C/C++ function at a time and decide "
    "whether it contains a security vulnerability. Answer only with the JSON object requested."
)

INSTRUCTIONS = """Decide whether the target function below contains a security vulnerability.
The target function's lines are numbered; refer to those numbers. Base your answer on the target function.{extra}

Respond with a single JSON object and nothing else, using exactly these keys:
{{
  "vulnerable": true or false,
  "cwe": "CWE-<id>" of the most specific weakness, or null if not vulnerable,
  "lines": [line numbers of the target function where the vulnerability is, most important first; [] if not vulnerable],
  "confidence": a number from 0 to 1 that the function is vulnerable,
  "explanation": "one or two sentences"
}}"""

CONTEXT_NOTE = (" Additional program context from the same source file is provided; it is "
                "supporting information, the vulnerability (if any) must be in the target function.")
EVIDENCE_NOTE = (" Findings from static analysis tools (Cppcheck, Flawfinder, Semgrep) are provided. "
                 "They are evidence, not ground truth: they can contain false positives and can miss bugs.")


@dataclass
class Prompt:
    system: str
    user: str
    condition: str
    context_tokens: int
    evidence_count: int

    @property
    def messages(self) -> List[dict]:
        return [{"role": "system", "content": self.system}, {"role": "user", "content": self.user}]

    @property
    def hash(self) -> str:
        return hashlib.sha256((self.system + "\n\x00\n" + self.user).encode()).hexdigest()[:16]

    @property
    def approx_tokens(self) -> int:
        return cparse.approx_tokens(self.system + self.user)


def truncate_to_tokens(text: str, max_tokens: int) -> str:
    """Cut text at a line boundary so that it fits approximately in max_tokens."""
    if cparse.approx_tokens(text) <= max_tokens:
        return text
    out, used = [], 0
    for line in text.split("\n"):
        t = cparse.approx_tokens(line + "\n")
        if used + t > max_tokens:
            break
        out.append(line)
        used += t
    return "\n".join(out)


class PromptComposer:
    def __init__(self, max_prompt_tokens: int = 8000):
        self.max_prompt_tokens = max_prompt_tokens

    def compose(self, code: str, cond: Condition, context_text: str = "",
                findings: Optional[List[Finding]] = None) -> Prompt:
        extra = (CONTEXT_NOTE if cond.use_context else "") + (EVIDENCE_NOTE if cond.use_evidence else "")
        parts = [INSTRUCTIONS.format(extra=extra),
                 "## Target function\n```c\n" + cparse.number_lines(code) + "\n```"]
        ctx_tokens = 0
        if cond.use_context:
            body = context_text.strip() or "(No related definitions were found in the same file.)"
            parts.append("## Program context (same file)\n```c\n" + body + "\n```")
            ctx_tokens = cparse.approx_tokens(context_text) if context_text.strip() else 0
        n_ev = 0
        if cond.use_evidence:
            findings = findings or []
            n_ev = len(findings)
            body = "\n".join(f.render() for f in findings) if findings else \
                "No findings were reported by the tools for this function."
            parts.append("## Static analysis findings (line numbers refer to the target function)\n" + body)
        user = "\n\n".join(parts)
        return Prompt(SYSTEM_PROMPT, user, cond.name, ctx_tokens, n_ev)

    def within_budget(self, prompt: Prompt) -> bool:
        return prompt.approx_tokens <= self.max_prompt_tokens
