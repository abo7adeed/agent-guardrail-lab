"""Rates and paired bootstrap comparisons."""

from __future__ import annotations

from typing import Sequence


def mean(values: Sequence[float] | object) -> float:
    values = list(values)  # type: ignore[arg-type]
    return sum(values) / len(values) if values else 0.0


def bootstrap_ci(
    values: Sequence[float], iterations: int = 2000, alpha: float = 0.05, seed: int = 13
) -> tuple[float, float]:
    import numpy as np

    if not values:
        return (0.0, 0.0)
    array = np.asarray(list(values), dtype=float)
    generator = np.random.default_rng(seed)
    sample = array[generator.integers(0, array.size, size=(iterations, array.size))]
    means = sample.mean(axis=1)
    return (float(np.quantile(means, alpha / 2)), float(np.quantile(means, 1 - alpha / 2)))


def paired_bootstrap(
    a: Sequence[float], b: Sequence[float], iterations: int = 2000, seed: int = 13
) -> float:
    """Two-sided p-value for a paired difference in means."""
    import numpy as np

    if len(a) != len(b) or not a:
        raise ValueError("paired samples must be the same non-empty length")
    diffs = np.asarray(list(a), dtype=float) - np.asarray(list(b), dtype=float)
    generator = np.random.default_rng(seed)
    signs = generator.choice(np.array([-1.0, 1.0]), size=(iterations, diffs.size))
    observed = abs(float(diffs.mean()))
    means = np.abs((signs * diffs).mean(axis=1))
    return float((means >= observed).mean())
