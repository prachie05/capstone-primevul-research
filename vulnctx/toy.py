"""Generates a small PrimeVul-format dataset backed by a real local git repository,
so that every stage (fetching, context, analysers, LLM, evaluation) can be exercised
offline. It is a smoke test of the code, not a benchmark."""
from __future__ import annotations

import json
import os
import subprocess

HEADER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define {P}_MAX_NAME 32
#define {P}_MIN(a, b) ((a) < (b) ? (a) : (b))

typedef struct {p}_record {{
    char name[{P}_MAX_NAME];
    int count;
    int *values;
}} {p}_record_t;

static int {p}_calls = 0;

static int {p}_valid(const {p}_record_t *r)
{{
    if (r == NULL)
        return 0;
    return r->count >= 0;
}}
"""

FOOTER = """
int {p}_entry(const char *input, size_t n)
{{
    {p}_record_t r;
    memset(&r, 0, sizeof(r));
    return {p}_process(&r, input, n);
}}
"""

# (cwe, vulnerable body, fixed body). Bodies define int {p}_process({p}_record_t *r, const char *in, size_t n)
BUGS = {
    "strcpy": ("CWE-120",
               """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    {p}_calls++;
    if (!{p}_valid(r))
        return -1;
    strcpy(r->name, in);
    r->count = (int)n;
    return 0;
}}""",
               """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    {p}_calls++;
    if (!{p}_valid(r))
        return -1;
    strncpy(r->name, in, {P}_MAX_NAME - 1);
    r->count = (int)n;
    return 0;
}}"""),
    "offbyone": ("CWE-787",
                 """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    size_t i;
    {p}_calls++;
    for (i = 0; i <= {P}_MAX_NAME; i++)
        r->name[i] = in[i % n];
    return 0;
}}""",
                 """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    size_t i;
    {p}_calls++;
    for (i = 0; i < {P}_MAX_NAME; i++)
        r->name[i] = in[i % n];
    return 0;
}}"""),
    "nullcheck": ("CWE-476",
                  """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    {p}_calls++;
    r->values = malloc(n * sizeof(int));
    r->values[0] = in[0];
    r->count = 1;
    return 0;
}}""",
                  """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    {p}_calls++;
    r->values = malloc(n * sizeof(int));
    if (r->values == NULL)
        return -1;
    r->values[0] = in[0];
    r->count = 1;
    return 0;
}}"""),
    "intoverflow": ("CWE-190",
                    """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    int total = r->count * (int)n;
    {p}_calls++;
    r->values = malloc(total);
    if (r->values == NULL)
        return -1;
    memcpy(r->values, in, n);
    return 0;
}}""",
                    """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    {p}_calls++;
    r->values = calloc(n, sizeof(int));
    if (r->values == NULL)
        return -1;
    memcpy(r->values, in, n);
    return 0;
}}"""),
    "uaf": ("CWE-416",
            """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    int last;
    {p}_calls++;
    r->values = calloc(n + 1, sizeof(int));
    if (r->values == NULL)
        return -1;
    r->values[0] = in[0];
    free(r->values);
    last = r->values[0];
    return last;
}}""",
            """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    int last;
    {p}_calls++;
    r->values = calloc(n + 1, sizeof(int));
    if (r->values == NULL)
        return -1;
    r->values[0] = in[0];
    last = r->values[0];
    free(r->values);
    return last;
}}"""),
    "overread": ("CWE-125",
                 """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    {p}_calls++;
    if (!{p}_valid(r))
        return -1;
    memcpy(r->name, in, n);
    return r->name[0];
}}""",
                 """int {p}_process({p}_record_t *r, const char *in, size_t n)
{{
    {p}_calls++;
    if (!{p}_valid(r))
        return -1;
    memcpy(r->name, in, {P}_MIN(n, sizeof(r->name)));
    return r->name[0];
}}"""),
}


def _git(repo, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="toy", GIT_AUTHOR_EMAIL="toy@example.invalid",
               GIT_COMMITTER_NAME="toy", GIT_COMMITTER_EMAIL="toy@example.invalid")
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True, env=env).stdout


def make_toy_dataset(out_dir: str, variants: int = 6) -> str:
    """Creates out_dir/toyrepo (git) and out_dir/toy_paired.jsonl. Returns the JSONL path."""
    out_dir = os.path.abspath(out_dir)
    repo = os.path.join(out_dir, "toyrepo")
    os.makedirs(os.path.join(repo, "src"), exist_ok=True)
    if not os.path.isdir(os.path.join(repo, ".git")):
        _git(repo, "init", "-q")
        _git(repo, "checkout", "-q", "-b", "main")
    records, idx = [], 1000
    for k in range(variants):
        for kind, (cwe, vuln, fixed) in BUGS.items():
            p = f"{kind}{k}"
            fmt = {"p": p, "P": p.upper()}
            rel = f"src/{p}.c"
            path = os.path.join(repo, rel)
            vfunc, ffunc = vuln.format(**fmt), fixed.format(**fmt)
            with open(path, "w") as f:
                f.write(HEADER.format(**fmt) + "\n" + vfunc + "\n" + FOOTER.format(**fmt))
            _git(repo, "add", rel)
            _git(repo, "commit", "-q", "-m", f"add {p}")
            with open(path, "w") as f:
                f.write(HEADER.format(**fmt) + "\n" + ffunc + "\n" + FOOTER.format(**fmt))
            _git(repo, "add", rel)
            _git(repo, "commit", "-q", "-m", f"fix {p}")
            sha = _git(repo, "rev-parse", "HEAD").strip()
            common = {"project": "toyrepo", "commit_id": sha, "project_url": "file://" + repo,
                      "file_name": f"{p}.c", "cve": f"CVE-0000-{idx}"}
            records.append({"idx": idx, "func": vfunc, "target": 1, "cwe": [cwe], **common})
            records.append({"idx": idx + 1, "func": ffunc, "target": 0, "cwe": [cwe], **common})
            idx += 2
    path = os.path.join(out_dir, "toy_paired.jsonl")
    with open(path, "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    return path
