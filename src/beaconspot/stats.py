"""Small robust statistics, kept dependency-free and easy to check by hand."""

from __future__ import annotations

import math
from collections.abc import Sequence


def quantile(sorted_values: Sequence[float], p: float) -> float:
    """Linear-interpolation quantile (NumPy's default) of an already sorted sequence."""
    if not sorted_values:
        raise ValueError("quantile of an empty sequence")
    if not 0.0 <= p <= 1.0:
        raise ValueError("p must be between 0 and 1")
    k = (len(sorted_values) - 1) * p
    lo = math.floor(k)
    hi = min(lo + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


def quartiles(values: Sequence[float]) -> tuple[float, float, float]:
    s = sorted(values)
    return quantile(s, 0.25), quantile(s, 0.5), quantile(s, 0.75)


def median(values: Sequence[float]) -> float:
    return quantile(sorted(values), 0.5)


def mad(values: Sequence[float], center: float | None = None) -> float:
    """Median absolute deviation around ``center`` (the median by default)."""
    m = median(values) if center is None else center
    return median([abs(v - m) for v in values])


def bowley_skew(q1: float, q2: float, q3: float) -> float:
    """Quartile skewness in [-1, 1]; 0 when the middle half is symmetric or has no spread."""
    spread = q3 - q1
    if spread <= 0:
        return 0.0
    return max(-1.0, min(1.0, (q3 + q1 - 2 * q2) / spread))


def clamp01(x: float) -> float:
    return 0.0 if x < 0 else 1.0 if x > 1 else x
