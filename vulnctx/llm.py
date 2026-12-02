"""LLM clients. All use plain HTTP (requests), so no vendor SDK is needed.

  openai     : any OpenAI-compatible /chat/completions endpoint: OpenAI, Ollama
               (http://localhost:11434/v1), vLLM, LM Studio, OpenRouter, Groq, Together...
  anthropic  : Anthropic Messages API
  fake       : deterministic offline stand-in used by the tests and the smoke run

Every response is cached on disk keyed by (model, settings, run index, prompt), so an
interrupted run resumes where it stopped and re-running never pays twice.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import threading
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional


@dataclass
class Response:
    text: str
    input_tokens: int
    output_tokens: int
    latency_s: float
    cached: bool = False
    error: Optional[str] = None


class LLMClient:
    model: str = ""
    temperature: float = 0.0
    max_tokens: int = 512

    rpm: Optional[float] = None          # client-side requests-per-minute cap (free tiers)
    _next_slot = 0.0
    _slot_lock = threading.Lock()

    def settings_key(self) -> str:
        key = {"provider": type(self).__name__, "model": self.model,
               "temperature": self.temperature, "max_tokens": self.max_tokens,
               "seed": getattr(self, "seed", None)}
        if getattr(self, "extra", None):
            key["extra"] = self.extra
        return json.dumps(key, sort_keys=True)

    def _throttle(self) -> None:
        if not self.rpm:
            return
        with self._slot_lock:
            now = time.time()
            wait = self._next_slot - now
            self._next_slot = max(now, self._next_slot) + 60.0 / self.rpm
        if wait > 0:
            time.sleep(wait)

    def _call(self, messages: List[dict], run_idx: int) -> Response:
        raise NotImplementedError

    def query(self, messages: List[dict], run_idx: int = 0, retries: int = 6) -> Response:
        last = None
        for attempt in range(retries):
            self._throttle()
            try:
                return self._call(messages, run_idx)
            except RetryableError as e:
                last = str(e)
                if e.retry_after is not None and e.retry_after > 600:
                    # a daily quota, not a per-minute one: stop instead of hammering the API
                    raise QuotaExhausted(f"{last} (retry after {e.retry_after:.0f}s)")
                wait = e.retry_after if e.retry_after is not None else (2 ** attempt) + random.random()
                time.sleep(min(600, wait + 0.5))
        return Response("", 0, 0, 0.0, error=f"failed after {retries} attempts: {last}")


class RetryableError(Exception):
    def __init__(self, msg: str, retry_after: Optional[float] = None):
        super().__init__(msg)
        self.retry_after = retry_after


class QuotaExhausted(Exception):
    """Daily quota used up. The run stops; finished calls are cached, so just rerun later."""


def _retry_after(headers) -> Optional[float]:
    v = headers.get("retry-after") or headers.get("Retry-After")
    if v is None:
        return None
    try:
        return float(v)
    except ValueError:
        return None


def _post(url: str, headers: dict, payload: dict, timeout: int) -> dict:
    import requests
    try:
        r = requests.post(url, headers=headers, json=payload, timeout=timeout)
    except (requests.ConnectionError, requests.Timeout) as e:
        raise RetryableError(str(e))
    if r.status_code in (408, 409, 429) or r.status_code >= 500:
        raise RetryableError(f"HTTP {r.status_code}: {r.text[:200]}", _retry_after(r.headers))
    if r.status_code >= 400:
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:500]}")
    return r.json()


class OpenAICompatClient(LLMClient):
    def __init__(self, model: str, base_url: str = "https://api.openai.com/v1",
                 api_key_env: str = "OPENAI_API_KEY", temperature: float = 0.0,
                 max_tokens: int = 512, seed: Optional[int] = 1234, json_mode: bool = True,
                 timeout: int = 180, rpm: Optional[float] = None, extra: Optional[dict] = None):
        self.model, self.base_url = model, base_url.rstrip("/")
        self.api_key = os.environ.get(api_key_env, "") if api_key_env else ""
        self.temperature, self.max_tokens, self.seed = temperature, max_tokens, seed
        self.json_mode, self.timeout = json_mode, timeout
        self.rpm, self.extra = rpm, dict(extra or {})
        self._slot_lock = threading.Lock()

    def _call(self, messages, run_idx):
        payload = {"model": self.model, "messages": messages, "temperature": self.temperature,
                   "max_tokens": self.max_tokens}
        if self.seed is not None:
            payload["seed"] = self.seed + run_idx
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}
        payload.update(self.extra)       # provider-specific options, e.g. reasoning_effort
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        t0 = time.time()
        d = _post(f"{self.base_url}/chat/completions", headers, payload, self.timeout)
        dt = time.time() - t0
        text = (d.get("choices") or [{}])[0].get("message", {}).get("content") or ""
        u = d.get("usage") or {}
        return Response(text, int(u.get("prompt_tokens", 0)), int(u.get("completion_tokens", 0)), dt)


class OllamaClient(LLMClient):
    """Local models through Ollama's native API (free, no rate limits).

    The native API is used instead of Ollama's OpenAI-compatible one because it lets us set
    the context window (num_ctx) per request. Ollama otherwise uses a small default window
    and SILENTLY cuts longer prompts, which would quietly remove context or evidence."""

    def __init__(self, model: str, base_url: str = "http://localhost:11434", temperature: float = 0.0,
                 max_tokens: int = 400, seed: Optional[int] = 1234, num_ctx: int = 8192,
                 json_mode: bool = True, think: Optional[bool] = None, timeout: int = 600,
                 rpm: Optional[float] = None, num_gpu: Optional[int] = None):
        self.model, self.base_url = model, base_url.rstrip("/")
        for suffix in ("/v1", "/api"):
            if self.base_url.endswith(suffix):
                self.base_url = self.base_url[: -len(suffix)]
        self.temperature, self.max_tokens, self.seed = temperature, max_tokens, seed
        self.num_ctx, self.json_mode, self.think, self.timeout = num_ctx, json_mode, think, timeout
        self.rpm, self._slot_lock = rpm, threading.Lock()
        self.num_gpu = num_gpu          # layers on the GPU; 99 = all (overrides Ollama's own estimate)
        self.extra = {"num_ctx": num_ctx, "think": think}

    def _call(self, messages, run_idx):
        payload = {"model": self.model, "messages": messages, "stream": False,
                   "options": {"temperature": self.temperature, "num_ctx": self.num_ctx,
                               "num_predict": self.max_tokens}}
        if self.seed is not None:
            payload["options"]["seed"] = self.seed + run_idx
        if self.num_gpu is not None:
            payload["options"]["num_gpu"] = self.num_gpu
        if self.json_mode:
            payload["format"] = "json"
        if self.think is not None:
            payload["think"] = self.think
        t0 = time.time()
        d = _post(f"{self.base_url}/api/chat", {"Content-Type": "application/json"}, payload, self.timeout)
        dt = time.time() - t0
        text = (d.get("message") or {}).get("content") or ""
        n_in, n_out = int(d.get("prompt_eval_count") or 0), int(d.get("eval_count") or 0)
        if n_in + n_out >= self.num_ctx:
            # the prompt filled the window, so Ollama may have cut it: do not trust this answer
            return Response(text, n_in, n_out, dt, error=f"context window full ({n_in}+{n_out} >= num_ctx "
                                                          f"{self.num_ctx}); raise llm.num_ctx")
        return Response(text, n_in, n_out, dt)


class AnthropicClient(LLMClient):
    def __init__(self, model: str, api_key_env: str = "ANTHROPIC_API_KEY", temperature: float = 0.0,
                 max_tokens: int = 512, timeout: int = 180, base_url: str = "https://api.anthropic.com",
                 rpm: Optional[float] = None):
        self.model, self.temperature, self.max_tokens = model, temperature, max_tokens
        self.rpm, self._slot_lock = rpm, threading.Lock()
        self.api_key = os.environ.get(api_key_env, "")
        self.timeout, self.base_url = timeout, base_url.rstrip("/")
        self.seed = None   # not supported by this API

    def _call(self, messages, run_idx):
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        msgs = [m for m in messages if m["role"] != "system"]
        payload = {"model": self.model, "max_tokens": self.max_tokens, "temperature": self.temperature,
                   "system": system, "messages": msgs}
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01",
                   "content-type": "application/json"}
        t0 = time.time()
        d = _post(f"{self.base_url}/v1/messages", headers, payload, self.timeout)
        dt = time.time() - t0
        text = "".join(b.get("text", "") for b in d.get("content", []) if b.get("type") == "text")
        u = d.get("usage") or {}
        return Response(text, int(u.get("input_tokens", 0)), int(u.get("output_tokens", 0)), dt)


class FakeLLM(LLMClient):
    """Deterministic offline model for tests. Its behaviour depends only on the prompt
    text and the run index, roughly like a weak detector that over-trusts evidence."""
    RISKY = {"strcpy": "CWE-120", "sprintf": "CWE-120", "memcpy": "CWE-787", "strcat": "CWE-120",
             "gets": "CWE-242", "free": "CWE-416", "malloc": "CWE-190", "[": "CWE-125"}

    def __init__(self, model: str = "fake-detector", temperature: float = 0.0, max_tokens: int = 512,
                 malformed_rate: float = 0.03, seed: int = 0):
        self.model, self.temperature, self.max_tokens = model, temperature, max_tokens
        self.malformed_rate, self.seed = malformed_rate, seed

    def _call(self, messages, run_idx):
        user = messages[-1]["content"]
        h = int(hashlib.sha256((user + f"|{run_idx if self.temperature > 0 else 0}").encode()).hexdigest(), 16)
        rng = random.Random(h)
        code = user.split("## Target function", 1)[1].split("```", 2)[1] if "## Target function" in user else user
        code_lines = code.split("\n")[1:]
        score, cwe, lines = -0.6, None, []
        for i, line in enumerate(code_lines, 1):
            body = line.split("|", 1)[-1]
            for tok, c in self.RISKY.items():
                if re.search(r"\b" + re.escape(tok) + r"\b" if tok.isalpha() else re.escape(tok), body):
                    score += 0.35
                    cwe = cwe or c
                    lines.append(i)
        if "## Static analysis findings" in user:
            ev = user.split("## Static analysis findings", 1)[1]
            ev_lines = [int(x) for x in re.findall(r"\] line (\d+)", ev)]
            if ev_lines:
                score += 0.5
                lines = ev_lines + lines
                m = re.search(r"(CWE-\d+)", ev)
                cwe = m.group(1) if m else cwe
            else:
                score -= 0.3
        if "## Program context" in user and "No related definitions" not in user:
            score += 0.1 if ("if (" in user.split("## Program context")[1]) else -0.1
        score += rng.gauss(0, 0.35 if self.temperature > 0 else 0.25)
        vuln = score > 0
        conf = 1 / (1 + 2.718 ** (-3 * score))
        obj = {"vulnerable": vuln, "cwe": cwe if vuln else None,
               "lines": list(dict.fromkeys(lines))[:3] if vuln else [],
               "confidence": round(conf, 3), "explanation": "fake model output"}
        text = json.dumps(obj)
        if rng.random() < self.malformed_rate:
            text = "Sure! " + text[:-5]            # broken JSON, like a real model sometimes does
        elif rng.random() < 0.2:
            text = "```json\n" + text + "\n```"
        n_in = (len(messages[0]["content"]) + len(user)) // 4
        return Response(text, n_in, len(text) // 4, 0.01 + n_in / 200000)


def make_client(cfg: dict) -> LLMClient:
    p = cfg.get("provider", "fake")
    common = dict(temperature=cfg.get("temperature", 0.0), max_tokens=cfg.get("max_tokens", 512))
    if p == "openai":
        return OpenAICompatClient(cfg["model"], base_url=cfg.get("base_url", "https://api.openai.com/v1"),
                                  api_key_env=cfg.get("api_key_env", "OPENAI_API_KEY"),
                                  seed=cfg.get("seed", 1234), json_mode=cfg.get("json_mode", True),
                                  timeout=cfg.get("timeout", 180), rpm=cfg.get("rpm"),
                                  extra=cfg.get("extra_params"), **common)
    if p == "ollama":
        return OllamaClient(cfg["model"], base_url=cfg.get("base_url", "http://localhost:11434"),
                            seed=cfg.get("seed", 1234), num_ctx=cfg.get("num_ctx", 8192),
                            json_mode=cfg.get("json_mode", True), think=cfg.get("think"),
                            timeout=cfg.get("timeout", 600), rpm=cfg.get("rpm"),
                            num_gpu=cfg.get("num_gpu"), **common)
    if p == "anthropic":
        return AnthropicClient(cfg["model"], api_key_env=cfg.get("api_key_env", "ANTHROPIC_API_KEY"),
                               timeout=cfg.get("timeout", 180), rpm=cfg.get("rpm"), **common)
    if p == "fake":
        return FakeLLM(cfg.get("model", "fake-detector"), malformed_rate=cfg.get("malformed_rate", 0.03),
                       **common)
    raise ValueError(f"unknown provider {p}")


class ResponseCache:
    """Append-only JSONL cache. Thread-safe."""

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.data: Dict[str, dict] = {}
        from .data import ensure_newline
        ensure_newline(path)
        if os.path.exists(path):
            with open(path, encoding="utf8") as f:
                for line in f:
                    try:
                        d = json.loads(line)
                        self.data[d["key"]] = d
                    except (json.JSONDecodeError, KeyError):
                        continue   # a line cut off by a crash

    @staticmethod
    def key(client: LLMClient, prompt_hash: str, run_idx: int) -> str:
        return hashlib.sha256(f"{client.settings_key()}|{prompt_hash}|{run_idx}".encode()).hexdigest()

    def get(self, key: str) -> Optional[Response]:
        d = self.data.get(key)
        if d is None:
            return None
        r = Response(**{k: d[k] for k in Response.__dataclass_fields__ if k in d})
        r.cached = True
        return r

    def put(self, key: str, resp: Response) -> None:
        if resp.error:
            return   # never cache failures
        d = asdict(resp)
        d["key"] = key
        d.pop("cached", None)
        with self.lock:
            self.data[key] = d
            with open(self.path, "a", encoding="utf8") as f:
                f.write(json.dumps(d, ensure_ascii=False) + "\n")
