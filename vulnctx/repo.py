"""Fetches the source file that contains each function, at the right version.

* vulnerable sample -> file at the PARENT of the fix commit
* patched sample    -> file at the fix commit

Two methods:
  github : GitHub REST API (commit metadata) + raw.githubusercontent.com (file).
           Light and fast. Set GITHUB_TOKEN to raise the API rate limit (60/h -> 5000/h).
  git    : `git fetch --depth 2 <url> <sha>` into a cached bare repo, then `git show`.
           Works for any git host (and for local file:// repos used by the tests).
Everything is cached on disk, so each file is downloaded once.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .data import Sample


@dataclass
class FetchResult:
    text: Optional[str]
    path: Optional[str]        # repository path of the file
    status: str                # ok | no-commit | no-file | ambiguous-file | error:<msg>


class SourceFetcher:
    def __init__(self, cache_dir: str, method: str = "auto", timeout: int = 60):
        self.cache_dir = cache_dir
        self.method = method
        self.timeout = timeout
        self._locks: dict = {}
        self._locks_guard = threading.Lock()
        os.makedirs(os.path.join(cache_dir, "files"), exist_ok=True)
        os.makedirs(os.path.join(cache_dir, "commits"), exist_ok=True)
        os.makedirs(os.path.join(cache_dir, "repos"), exist_ok=True)

    # ------------------------------------------------------------------ public
    def fetch(self, s: Sample) -> FetchResult:
        if not s.commit_id or not s.project_url:
            return FetchResult(None, None, "no-commit")
        method = self.method
        if method == "auto":
            method = "github" if "github.com" in s.project_url else "git"
        try:
            meta = self._commit_meta(s.project_url, s.commit_id, method)
        except Exception as e:  # network, auth, missing commit...
            return FetchResult(None, None, f"error:{type(e).__name__}:{str(e)[:120]}")
        if meta is None:
            return FetchResult(None, None, "no-commit")
        path, status = self._choose_path(meta["files"], s.file_name)
        if path is None:
            return FetchResult(None, None, status)
        sha = meta["parent"] if s.version == "vuln" else s.commit_id
        if not sha:
            return FetchResult(None, path, "no-parent")
        try:
            text = self._file_at(s.project_url, sha, path, method)
        except Exception as e:
            return FetchResult(None, path, f"error:{type(e).__name__}:{str(e)[:120]}")
        if text is None:
            return FetchResult(None, path, "no-file")
        return FetchResult(text, path, status)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _choose_path(files: List[str], file_name: str) -> Tuple[Optional[str], str]:
        if not file_name:
            c_files = [f for f in files if re.search(r"\.(c|cc|cpp|cxx|h|hpp)$", f)]
            return (c_files[0], "ok") if len(c_files) == 1 else (None, "ambiguous-file")
        if file_name in files:
            return file_name, "ok"
        base = posixpath.basename(file_name)
        matches = [f for f in files if posixpath.basename(f) == base]
        if len(matches) == 1:
            return matches[0], "ok"
        if len(matches) > 1:
            suffix = [f for f in matches if f.endswith(file_name)]
            if len(suffix) == 1:
                return suffix[0], "ok"
            return sorted(matches)[0], "ambiguous-file"
        return None, "no-file"

    @staticmethod
    def _owner_repo(url: str) -> Tuple[str, str]:
        m = re.search(r"github\.com[/:]([^/]+)/([^/#?]+?)(?:\.git)?/?$", url.strip())
        if not m:
            raise ValueError(f"not a GitHub URL: {url}")
        return m.group(1), m.group(2)

    def _key(self, *parts: str) -> str:
        return hashlib.sha1("|".join(parts).encode()).hexdigest()

    def _lock(self, url: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks.setdefault(url, threading.Lock())

    def _commit_meta(self, url: str, sha: str, method: str) -> Optional[dict]:
        if method == "git":          # git operations on one repo must not overlap
            with self._lock(url):
                return self._commit_meta_cached(url, sha, method)
        return self._commit_meta_cached(url, sha, method)

    def _commit_meta_cached(self, url: str, sha: str, method: str) -> Optional[dict]:
        cpath = os.path.join(self.cache_dir, "commits", self._key(url, sha) + ".json")
        if os.path.exists(cpath):
            with open(cpath) as f:
                return json.load(f)
        meta = self._commit_meta_github(url, sha) if method == "github" else self._commit_meta_git(url, sha)
        if meta is not None:
            with open(cpath, "w") as f:
                json.dump(meta, f)
        return meta

    def _file_at(self, url: str, sha: str, path: str, method: str) -> Optional[str]:
        fpath = os.path.join(self.cache_dir, "files", self._key(url, sha, path))
        if os.path.exists(fpath):
            with open(fpath, encoding="utf8", errors="replace") as f:
                return f.read()
        if method == "github":
            text = self._file_github(url, sha, path)
        else:
            with self._lock(url):
                text = self._file_git(url, sha, path)
        if text is not None:
            with open(fpath, "w", encoding="utf8") as f:
                f.write(text)
        return text

    # ------------------------------------------------------------------ github
    def _get(self, url: str, accept: str = "application/vnd.github+json"):
        import requests
        headers = {"Accept": accept, "User-Agent": "vulnctx-research-pipeline"}
        tok = os.environ.get("GITHUB_TOKEN")
        if tok and "api.github.com" in url:
            headers["Authorization"] = f"Bearer {tok}"
        for attempt in range(5):
            r = requests.get(url, headers=headers, timeout=self.timeout)
            if r.status_code in (403, 429) and "rate limit" in r.text.lower():
                reset = int(r.headers.get("X-RateLimit-Reset", time.time() + 60))
                time.sleep(min(max(reset - time.time(), 5), 900))
                continue
            if r.status_code >= 500:
                time.sleep(2 ** attempt)
                continue
            return r
        return r

    def _commit_meta_github(self, url: str, sha: str) -> Optional[dict]:
        owner, repo = self._owner_repo(url)
        files: List[str] = []
        parent = None
        page = 1
        while True:   # commits with >300 files are paginated
            r = self._get(f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}?per_page=100&page={page}")
            if r.status_code == 404 or r.status_code == 422:
                return None
            r.raise_for_status()
            d = r.json()
            if parent is None:
                parents = d.get("parents") or []
                parent = parents[0]["sha"] if parents else None
            batch = [f["filename"] for f in d.get("files", [])]
            files.extend(batch)
            if len(batch) < 100 or page >= 30:
                break
            page += 1
        return {"parent": parent, "files": files}

    def _file_github(self, url: str, sha: str, path: str) -> Optional[str]:
        owner, repo = self._owner_repo(url)
        r = self._get(f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}", accept="*/*")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.content.decode("utf8", errors="replace")

    # ------------------------------------------------------------------ git
    def _repo_dir(self, url: str) -> str:
        d = os.path.join(self.cache_dir, "repos", self._key(url))
        if not os.path.isdir(d):
            os.makedirs(d)
            self._git(d, "init", "--bare", "-q")
        return d

    def _git(self, repo: str, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "--git-dir", repo, *args], capture_output=True,
                              timeout=max(self.timeout, 600), check=check)

    def _commit_meta_git(self, url: str, sha: str) -> Optional[dict]:
        repo = self._repo_dir(url)
        have = self._git(repo, "cat-file", "-e", f"{sha}^{{commit}}", check=False).returncode == 0
        if not have:
            res = self._git(repo, "fetch", "-q", "--depth", "2", url, sha, check=False)
            if res.returncode != 0:
                return None
        parent = self._git(repo, "rev-parse", f"{sha}^", check=False)
        parent_sha = parent.stdout.decode().strip() if parent.returncode == 0 else None
        if parent_sha is None:   # shallow boundary: deepen once
            self._git(repo, "fetch", "-q", "--deepen", "1", url, sha, check=False)
            parent = self._git(repo, "rev-parse", f"{sha}^", check=False)
            parent_sha = parent.stdout.decode().strip() if parent.returncode == 0 else None
        files = self._git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha,
                          check=False).stdout.decode().split()
        return {"parent": parent_sha, "files": files}

    def _file_git(self, url: str, sha: str, path: str) -> Optional[str]:
        repo = self._repo_dir(url)
        res = self._git(repo, "show", f"{sha}:{path}", check=False)
        if res.returncode != 0:
            return None
        return res.stdout.decode("utf8", errors="replace")
