"""Statistics: exact McNemar, Holm correction, pair-clustered bootstrap.

Vulnerable and patched versions of one function are not independent, so every
bootstrap resamples whole PAIRS (cluster bootstrap)."""
from __future__ import annotations

from typing import Callable, Dict, List, Sequence, Tuple

import numpy as np
from scipy.stats import binomtest


def mcnemar_exact(correct_x: Sequence[bool], correct_y: Sequence[bool]) -> Dict[str, float]:
    x = np.asarray(correct_x, bool)
    y = np.asarray(correct_y, bool)
    b = int(np.sum(x & ~y))     # x right, y wrong
    c = int(np.sum(~x & y))     # x wrong, y right
    p = 1.0 if b + c == 0 else binomtest(b, b + c, 0.5, alternative="two-sided").pvalue
    return {"x_only": b, "y_only": c, "p": float(p)}


def holm(pvals: Sequence[float]) -> List[float]:
    m = len(pvals)
    order = np.argsort(pvals)
    adj = [0.0] * m
    running = 0.0
    for rank, i in enumerate(order):
        val = min(1.0, (m - rank) * pvals[i])
        running = max(running, val)
        adj[i] = running
    return adj


class ClusterBootstrap:
    """Resamples cluster (pair) ids with replacement; statistics are functions of
    index arrays into the per-sample data."""

    def __init__(self, cluster_ids: Sequence[str], n_boot: int = 2000, seed: int = 7):
        self.clusters = np.asarray(cluster_ids)
        uniq, inv = np.unique(self.clusters, return_inverse=True)
        self.members = [np.flatnonzero(inv == k) for k in range(len(uniq))]
        self.n_boot, self.seed = n_boot, seed

    def indices(self):
        rng = np.random.default_rng(self.seed)
        k = len(self.members)
        for _ in range(self.n_boot):
            pick = rng.integers(0, k, k)
            yield np.concatenate([self.members[j] for j in pick])

    def ci(self, stat: Callable[[np.ndarray], float], alpha: float = 0.05) -> Tuple[float, float, float, float]:
        """(estimate, low, high, two-sided bootstrap p for H0: stat == 0)."""
        full = np.arange(len(self.clusters))
        est = float(stat(full))
        vals = np.array([stat(idx) for idx in self.indices()], float)
        vals = vals[~np.isnan(vals)]
        if len(vals) == 0:
            return est, float("nan"), float("nan"), float("nan")
        lo, hi = np.quantile(vals, [alpha / 2, 1 - alpha / 2])
        p = 2 * min(np.mean(vals <= 0), np.mean(vals >= 0))
        return est, float(lo), float(hi), float(min(1.0, p))
