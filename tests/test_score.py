from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from beaconspot.allow import Allowlist, parse_entry
from beaconspot.flows import Flow
from beaconspot.score import (
    WEIGHTS,
    Settings,
    analyze,
    fmt_duration,
    iso,
    persistence_reference,
    score_pair,
)
from tests.helpers import T0, bursty, periodic


def comps(beacon: object) -> dict[str, float]:
    return {c.name: c.score for c in beacon.components}  # type: ignore[attr-defined]


def test_weights_sum_to_one() -> None:
    assert sum(WEIGHTS.values()) == pytest.approx(1.0)


def test_perfect_beacon_scores_one() -> None:
    report = analyze(periodic(200, 60), Settings(min_score=0))
    (b,) = report.beacons
    assert b.score == 1.0
    assert b.level == "high"
    assert b.period == 60 and b.jitter == 0
    assert set(comps(b)) == set(WEIGHTS)


def test_jittered_beacon_still_high_and_bursts_low() -> None:
    flows = periodic(150, 300, jitter=0.3) + bursty(150)
    report = analyze(flows, Settings(min_score=0))
    scores = {b.dst: b.score for b in report.beacons}
    assert scores["203.0.113.9"] >= 0.85
    assert scores["198.51.100.20"] < 0.6


def test_short_regular_burst_is_not_persistent() -> None:
    # 14 connections 5 s apart, inside a day-long capture: regular, but over in a minute.
    flows = periodic(14, 5, dst="192.0.2.50") + periodic(30, 3000, dst="192.0.2.60")
    report = analyze(flows, Settings(min_score=0))
    burst = next(b for b in report.beacons if b.dst == "192.0.2.50")
    assert comps(burst)["persistence"] < 0.01
    assert burst.score < 0.85


def test_duplicate_connections_are_one_check_in() -> None:
    flows = periodic(40, 60) + [
        Flow(f.ts + 0.2, f.src, f.dst, f.dport, f.proto, 300) for f in periodic(40, 60)
    ]
    (b,) = analyze(flows, Settings(min_score=0)).beacons
    assert b.connections == 40
    assert b.score == 1.0


def test_min_connections_and_zero_gaps() -> None:
    assert analyze(periodic(11, 60)).beacons == []
    same_time = [Flow(T0, "10.0.0.1", "192.0.2.1", 80, "tcp", 1)] * 20
    assert (
        score_pair(
            ("10.0.0.1", "192.0.2.1", 80, "tcp"),
            [(f.ts, 1) for f in same_time],
            Settings(merge_window=0),
        )
        is None
    )


def test_missing_sizes_leave_out_the_size_component() -> None:
    (b,) = analyze(periodic(50, 60, size=None), Settings(min_score=0)).beacons
    assert "size" not in comps(b)
    assert b.score == 1.0


def test_size_component_cases() -> None:
    zeros = analyze(periodic(50, 60, size=0), Settings(min_score=0)).beacons[0]
    assert comps(zeros)["size"] == 1.0
    mixed = periodic(50, 60)
    mixed = [
        Flow(f.ts, f.src, f.dst, f.dport, f.proto, 0 if i % 3 else 5000)
        for i, f in enumerate(mixed)
    ]
    assert comps(analyze(mixed, Settings(min_score=0)).beacons[0])["size"] == 1.0
    noisy = [
        Flow(f.ts, f.src, f.dst, f.dport, f.proto, 50 + 97 * i)
        for i, f in enumerate(periodic(51, 60))
    ]
    assert comps(analyze(noisy, Settings(min_score=0)).beacons[0])["size"] < 0.6


def test_float_noise_is_not_skew() -> None:
    """Regression: microsecond noise on a fixed period once read as a skew of up to +-1."""
    key = ("10.0.0.5", "203.0.113.9", 443, "tcp")
    noise = [0.0, 3e-6, -2e-6, 1e-6, 0.0, -4e-6, 2e-6, 0.0, 5e-6, -1e-6, 0.0, 1e-6, -3e-6]
    points = [(T0 + 60 * i + e, 300) for i, e in enumerate(noise)]
    b = score_pair(key, points, Settings(merge_window=0))
    assert b is not None
    assert comps(b)["symmetry"] == 1.0


def test_allowlist_and_prevalence() -> None:
    flows = []
    for i in range(5):
        flows += periodic(
            30, 1024, src=f"10.0.0.{i + 1}", dst="203.0.113.123", dport=123, proto="udp", size=48
        )
    flows += periodic(30, 600, dst="192.0.2.99")
    report = analyze(flows, Settings(min_score=0))
    assert {b.prevalence for b in report.beacons if b.dport == 123} == {5}
    allowed = analyze(flows, Settings(min_score=0), Allowlist([parse_entry(":123")]))
    assert [b.dst for b in allowed.beacons] == ["192.0.2.99"]
    assert allowed.allowlisted_pairs == 5 and allowed.allowlisted_flows == 150
    capped = analyze(flows, Settings(min_score=0, max_prevalence=4))
    assert [b.dst for b in capped.beacons] == ["192.0.2.99"]
    assert capped.prevalent_pairs == 5


def test_min_score_filters_and_order_is_deterministic() -> None:
    flows = periodic(60, 60, dst="192.0.2.2") + periodic(60, 60, dst="192.0.2.1") + bursty(80)
    report = analyze(flows)
    assert [b.dst for b in report.beacons] == ["192.0.2.1", "192.0.2.2"]
    assert report.flows == 200 and report.pairs == 3
    assert report.first == T0


@pytest.mark.parametrize(
    "kwargs",
    [{"min_connections": 3}, {"merge_window": -1}, {"min_score": 2}, {"max_prevalence": 0}],
)
def test_settings_validation(kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError):
        Settings(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("seconds", "text"),
    [(4.25, "4.2s"), (45, "45s"), (61, "1m 01s"), (3600, "1h 00m"), (90061, "1d 01h")],
)
def test_fmt_duration(seconds: float, text: str) -> None:
    assert fmt_duration(seconds) == text


def test_iso_and_reference() -> None:
    assert iso(T0) == "2026-01-01T00:00:00Z"
    assert persistence_reference(86400 * 7) == 12 * 3600
    assert persistence_reference(3600) == 1800
    assert persistence_reference(0) == 1.0


periods = st.floats(min_value=5, max_value=7200)
jitters = st.floats(min_value=0, max_value=0.6)


@settings(max_examples=60, deadline=None)
@given(n=st.integers(12, 200), period=periods, jitter=jitters, seed=st.integers(0, 10_000))
def test_score_is_bounded_and_order_independent(
    n: int, period: float, jitter: float, seed: int
) -> None:
    flows = periodic(n, period, jitter=jitter, seed=seed)
    a = analyze(flows, Settings(min_score=0))
    b = analyze(list(reversed(flows)), Settings(min_score=0))
    assert a.beacons == b.beacons
    for beacon in a.beacons:
        assert 0.0 <= beacon.score <= 1.0
        assert all(0.0 <= c.score <= 1.0 for c in beacon.components)


@settings(max_examples=60, deadline=None)
@given(
    n=st.integers(12, 120),
    period=periods,
    jitter=jitters,
    shift=st.floats(min_value=-1e6, max_value=1e6),
    factor=st.floats(min_value=0.5, max_value=20),
    seed=st.integers(0, 10_000),
)
def test_score_ignores_clock_offset_and_time_scale(
    n: int, period: float, jitter: float, shift: float, factor: float, seed: int
) -> None:
    """Moving the clock or slowing every check-in down by the same factor changes nothing."""
    key = ("10.0.0.5", "203.0.113.9", 443, "tcp")
    base = [(f.ts - T0, f.orig_bytes) for f in periodic(n, period, jitter=jitter, seed=seed)]
    s = Settings(merge_window=0)
    a = score_pair(key, [(T0 + t, b) for t, b in base], s)
    b = score_pair(key, [(T0 + shift + t * factor, b) for t, b in base], s)
    assert a is not None and b is not None
    assert b.score == pytest.approx(a.score, abs=2e-3)
