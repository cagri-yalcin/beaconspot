from __future__ import annotations

import statistics

import pytest
from hypothesis import given
from hypothesis import strategies as st

from beaconspot.stats import bowley_skew, clamp01, mad, median, quantile, quartiles

finite = st.floats(min_value=-1e9, max_value=1e9, allow_nan=False, allow_infinity=False)


def test_quantile_interpolates_like_numpy() -> None:
    s = [1.0, 2.0, 3.0, 4.0]
    assert quantile(s, 0.0) == 1.0
    assert quantile(s, 1.0) == 4.0
    assert quantile(s, 0.5) == 2.5
    assert quantile(s, 0.25) == 1.75
    assert quartiles([4.0, 1.0, 3.0, 2.0]) == (1.75, 2.5, 3.25)


def test_quantile_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        quantile([], 0.5)
    with pytest.raises(ValueError):
        quantile([1.0], 1.5)


def test_mad_of_known_values() -> None:
    assert mad([1.0, 1.0, 2.0, 2.0, 4.0, 6.0, 9.0]) == 1.0
    assert mad([5.0, 5.0, 5.0]) == 0.0
    assert mad([1.0, 3.0], center=0.0) == 2.0


def test_bowley_skew_sign_and_degenerate_case() -> None:
    assert bowley_skew(1, 2, 3) == 0.0
    assert bowley_skew(1, 1.5, 4) > 0  # long right tail
    assert bowley_skew(1, 3.5, 4) < 0
    assert bowley_skew(2, 2, 2) == 0.0


def test_clamp01() -> None:
    assert clamp01(-0.5) == 0.0
    assert clamp01(0.25) == 0.25
    assert clamp01(7) == 1.0


@given(st.lists(finite, min_size=1, max_size=60))
def test_median_matches_statistics_module(values: list[float]) -> None:
    assert median(values) == pytest.approx(statistics.median(values), rel=1e-9, abs=1e-6)


@given(st.lists(finite, min_size=1, max_size=60))
def test_quartiles_are_ordered_and_skew_bounded(values: list[float]) -> None:
    q1, q2, q3 = quartiles(values)
    assert min(values) <= q1 <= q2 <= q3 <= max(values)
    assert -1.0 <= bowley_skew(q1, q2, q3) <= 1.0
    assert mad(values) >= 0
