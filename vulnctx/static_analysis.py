"""Module 3: static analysis evidence (Conditions C and D).

Each analyser runs on the whole source file at the sample's version when it is
available (more context for Cppcheck), otherwise on the function alone. Findings are
kept only if they fall inside the function, and their line numbers are re-mapped to
the function's own numbering (line 1 = first line of the function as shown to the LLM).
Raw tool output is saved for reproducibility.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple

from . import cparse
from .cwe import normalize_cwe
from .data import Sample

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    tool: str
    rule: str
    line: int          # function-relative, 1-based
    severity: str      # high | medium | low
    cwe: Optional[str]
    message: str

    def render(self) -> str:
        cwe = f", {self.cwe}" if self.cwe else ""
        return f"- [{self.tool}] line {self.line}{cwe}, severity {self.severity}: {self.message} (rule {self.rule})"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


@dataclass
class RawFinding:
    tool: str
    rule: str
    line: int          # line in the analysed file
    severity: str
    cwe: Optional[str]
    message: str


# --------------------------------------------------------------------------- parsers (pure, unit-tested)

CPPCHECK_NOISE = {"missingInclude", "missingIncludeSystem", "unmatchedSuppression", "toomanyconfigs",
                  "checkersReport", "normalCheckLevelMaxBranches", "unusedFunction", "syntaxError",
                  "unknownMacro", "internalAstError", "preprocessorErrorDirective", "noValidConfiguration",
                  "cppcheckError", "internalError", "ConfigurationNotChecked", "information"}


def parse_cppcheck_xml(xml_text: str) -> List[RawFinding]:
    out = []
    if not xml_text.strip():
        return out
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for err in root.iter("error"):
        rid = err.get("id", "")
        sev = err.get("severity", "")
        if rid in CPPCHECK_NOISE or sev == "information":
            continue
        loc = err.find("location")
        if loc is None:
            continue
        severity = {"error": "high", "warning": "medium"}.get(sev, "low")
        cwe = err.get("cwe")
        out.append(RawFinding("cppcheck", rid, int(loc.get("line", "0")), severity,
                              f"CWE-{cwe}" if cwe and cwe != "0" else None,
                              err.get("msg", "")))
    return out


def parse_flawfinder_csv(csv_text: str) -> List[RawFinding]:
    out = []
    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        try:
            line = int(row.get("Line", "0"))
            level = int(row.get("Level", row.get("DefaultLevel", "1")) or 1)
        except ValueError:
            continue
        severity = "high" if level >= 4 else "medium" if level >= 2 else "low"
        cwe = normalize_cwe((row.get("CWEs") or "").split(",")[0])
        name = row.get("Name", "") or row.get("RuleId", "")
        msg = (row.get("Warning") or "").strip()
        out.append(RawFinding("flawfinder", name, line, severity, cwe, msg))
    return out


def parse_semgrep_json(json_text: str) -> List[RawFinding]:
    out = []
    try:
        data = json.loads(json_text or "{}")
    except json.JSONDecodeError:
        return out
    for r in data.get("results", []):
        extra = r.get("extra", {}) or {}
        sev = (extra.get("severity") or "").upper()
        severity = {"ERROR": "high", "WARNING": "medium"}.get(sev, "low")
        meta = extra.get("metadata", {}) or {}
        cwe = normalize_cwe(meta.get("cwe"))
        rule = r.get("check_id", "").split(".")[-1]
        out.append(RawFinding("semgrep", rule, int(r.get("start", {}).get("line", 0)), severity, cwe,
                              (extra.get("message") or "").strip()))
    return out


# --------------------------------------------------------------------------- runners

class StaticAnalyzer:
    name = "base"
    binary = ""

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def version(self) -> str:
        try:
            r = subprocess.run([self.binary, "--version"], capture_output=True, text=True, timeout=60)
            return (r.stdout or r.stderr).strip().splitlines()[0]
        except Exception:
            return "unavailable"

    def command(self, path: str, lang: str) -> List[str]:
        raise NotImplementedError

    def parse(self, stdout: str, stderr: str) -> List[RawFinding]:
        raise NotImplementedError

    def run(self, path: str, lang: str, timeout: int = 300) -> Tuple[List[RawFinding], str]:
        try:
            r = subprocess.run(self.command(path, lang), capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return [], "TIMEOUT"
        raw = f"$ {' '.join(self.command(path, lang))}\n--- stdout\n{r.stdout}\n--- stderr\n{r.stderr}"
        return self.parse(r.stdout, r.stderr), raw


class Cppcheck(StaticAnalyzer):
    name, binary = "cppcheck", "cppcheck"

    def command(self, path, lang):
        return ["cppcheck", "--enable=warning,style,performance,portability", "--inconclusive",
                "--xml", "--xml-version=2", "--quiet", f"--language={'c++' if lang == 'cpp' else 'c'}",
                "--suppress=missingIncludeSystem", "--suppress=missingInclude", path]

    def parse(self, stdout, stderr):
        return parse_cppcheck_xml(stderr)


class Flawfinder(StaticAnalyzer):
    name, binary = "flawfinder", "flawfinder"

    def command(self, path, lang):
        return ["flawfinder", "--csv", "--quiet", "--dataonly", "--minlevel=1", path]

    def parse(self, stdout, stderr):
        return parse_flawfinder_csv(stdout)


class Semgrep(StaticAnalyzer):
    name, binary = "semgrep", "semgrep"

    def __init__(self, config: str = "p/c"):
        self.config = config

    def command(self, path, lang):
        return ["semgrep", "scan", "--config", self.config, "--json", "--quiet", "--metrics=off",
                "--disable-version-check", path]

    def parse(self, stdout, stderr):
        return parse_semgrep_json(stdout)


def make_analyzers(names: List[str], semgrep_config: str = "p/c") -> List[StaticAnalyzer]:
    table = {"cppcheck": Cppcheck, "flawfinder": Flawfinder}
    out = []
    for n in names:
        out.append(Semgrep(semgrep_config) if n == "semgrep" else table[n]())
    return out


# --------------------------------------------------------------------------- normalisation

def to_function_findings(raw: List[RawFinding], func_start: int, func_end: int,
                         max_findings: int = 15) -> List[Finding]:
    """Keep findings inside [func_start, func_end] (file lines), renumber from 1,
    de-duplicate, sort by severity then line, cap the count."""
    seen = set()
    out = []
    for r in raw:
        if not (func_start <= r.line <= func_end):
            continue
        rel = r.line - func_start + 1
        key = (r.tool, r.rule, rel)
        if key in seen:
            continue
        seen.add(key)
        msg = re.sub(r"\s+", " ", r.message)[:200]
        out.append(Finding(r.tool, r.rule, rel, r.severity, r.cwe, msg))
    out.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 3), f.line, f.tool))
    out = out[:max_findings]
    out.sort(key=lambda f: (f.line, f.tool, f.rule))
    return out


class EvidenceCollector:
    def __init__(self, analyzers: List[StaticAnalyzer], raw_dir: str, max_findings: int = 15,
                 timeout: int = 300):
        self.analyzers = analyzers
        self.raw_dir = raw_dir
        self.max_findings = max_findings
        self.timeout = timeout
        os.makedirs(raw_dir, exist_ok=True)

    def tool_status(self) -> Dict[str, str]:
        return {a.name: (a.version() if a.available() else "MISSING") for a in self.analyzers}

    def collect(self, sample: Sample, file_text: Optional[str]) -> Tuple[List[Finding], Dict[str, object]]:
        """Returns normalised findings and a status dict (scope, per-tool counts)."""
        scope = "function"
        target_text = sample.code
        start, end = 1, sample.code.count("\n") + 1
        if file_text:
            loc = cparse.locate_function(file_text, sample.code, sample.func_name)
            if loc is not None and (loc.end_line - loc.start_line) == (end - 1):
                # analyse the whole file (line counts match, so numbering transfers 1:1)
                scope, target_text, start, end = "file", file_text, loc.start_line, loc.end_line
        ext = ".cpp" if sample.language == "cpp" else ".c"
        base = os.path.splitext(os.path.basename(sample.file_name or "func"))[0] or "func"
        status: Dict[str, object] = {"scope": scope}
        raw_all: List[RawFinding] = []
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, base + ext)
            with open(path, "w", encoding="utf8") as f:
                f.write(target_text)
            for a in self.analyzers:
                if not a.available():
                    status[a.name] = "missing"
                    continue
                found, raw = a.run(path, sample.language, self.timeout)
                raw_all.extend(found)
                status[a.name] = len([r for r in found if start <= r.line <= end])
                with open(os.path.join(self.raw_dir, f"{sample.id}.{a.name}.txt"), "w", encoding="utf8") as f:
                    f.write(raw)
        findings = to_function_findings(raw_all, start, end, self.max_findings)
        return findings, status
