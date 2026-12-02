"""Downloads the PrimeVul paired files from a Hugging Face mirror.

The official release is on Google Drive (linked from github.com/DLVulDet/PrimeVul);
`colin/PrimeVul` mirrors it with the original fields. The download is pinned to the
mirror's current commit, and the commit, sizes and SHA-256 hashes are written to
SOURCE.json next to the data, so the paper can state exactly which files were used.
Files that already exist are checked, not downloaded again.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Dict, List

REPO = "colin/PrimeVul"
FILES = ["primevul_test_paired.jsonl", "primevul_valid_paired.jsonl"]
REQUIRED_FIELDS = ["idx", "project", "commit_id", "project_url", "file_name", "func", "target", "cwe"]


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_file(path: str) -> Dict[str, int]:
    """Validates a PrimeVul JSONL file: every line parses and has the fields the loader uses."""
    n = vuln = 0
    with open(path, encoding="utf8") as f:
        for i, line in enumerate(f, 1):
            if not line.strip():
                continue
            rec = json.loads(line)          # raises on a damaged download
            missing = [k for k in REQUIRED_FIELDS if k not in rec]
            if missing:
                raise ValueError(f"{path}: line {i} lacks fields {missing}")
            n += 1
            vuln += int(rec["target"]) == 1
    if n == 0:
        raise ValueError(f"{path}: no records")
    return {"records": n, "vulnerable": vuln, "patched": n - vuln}


def download(data_dir: str, files: List[str] = FILES, repo: str = REPO, revision: str = "") -> dict:
    import requests
    os.makedirs(data_dir, exist_ok=True)
    src_path = os.path.join(data_dir, "SOURCE.json")
    source = json.load(open(src_path)) if os.path.exists(src_path) else {}
    headers = {"User-Agent": "vulnctx-research-pipeline"}
    if os.environ.get("HF_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['HF_TOKEN']}"
    if not revision:
        revision = source.get("revision", "")
    if not revision:
        r = requests.get(f"https://huggingface.co/api/datasets/{repo}", headers=headers, timeout=60)
        r.raise_for_status()
        revision = r.json()["sha"]
    source.update({"repo": repo, "revision": revision, "files": source.get("files", {})})
    for name in files:
        dest = os.path.join(data_dir, name)
        if not os.path.exists(dest):
            url = f"https://huggingface.co/datasets/{repo}/resolve/{revision}/{name}"
            print(f"downloading {name} ({repo}@{revision[:10]}) ...", flush=True)
            tmp = dest + ".part"
            for attempt in range(4):
                try:
                    with requests.get(url, headers=headers, stream=True, timeout=120) as r:
                        r.raise_for_status()
                        with open(tmp, "wb") as f:
                            for chunk in r.iter_content(1 << 20):
                                f.write(chunk)
                    break
                except requests.RequestException as e:
                    if attempt == 3:
                        raise
                    print(f"  retrying after error: {e}", flush=True)
                    time.sleep(5 * (attempt + 1))
            os.replace(tmp, dest)            # only a complete download gets the real name
        stats = check_file(dest)
        info = {"bytes": os.path.getsize(dest), "sha256": _sha256(dest), **stats}
        old = source["files"].get(name)
        if old and old.get("sha256") != info["sha256"]:
            print(f"WARNING: {name} differs from the version recorded in SOURCE.json")
        source["files"][name] = info
        print(f"{name}: {stats['records']} records ({stats['vulnerable']} vulnerable, "
              f"{stats['patched']} patched), sha256 {info['sha256'][:12]}", flush=True)
    with open(src_path, "w") as f:
        json.dump(source, f, indent=2)
    return source
