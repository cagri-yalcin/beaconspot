"""Score every (source, destination, port, protocol) pair for beacon-like behaviour.

A command-and-control implant "checks in" on a timer: the gaps between its
connections are close to one value, they keep coming for as long as the host is
up, and each check-in sends about the same number of bytes. People browsing do
the opposite: bursts of connections, long silences, payloads of every size.

Five components, each in [0, 1], each with the numbers behind it:

==============  ======  ==========================================================
regularity      0.30    1 - MAD(intervals) / median(intervals)
coverage        0.15    intervals seen / intervals a steady rhythm would give
persistence     0.20    how long the pair was active / min(half the capture, 12 h)
symmetry        0.10    1 - |Bowley skew of the intervals|
size            0.25    1 - MAD(bytes sent) / median(bytes sent)
==============  ======  ==========================================================

Persistence exists because a burst of browsing can be perfectly regular for a
minute; an implant keeps going for hours. How many internal hosts talk to the
same destination ("prevalence") is reported next to every result but is not
part of the score: a managed service and a worm both reach many hosts.

The score is their weighted mean. When the input has no byte counts the size
component is left out and the other weights are renormalised, and the output
says so.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from itertools import pairwise

from .allow import Allowlist
from .flows import Flow
from .stats import bowley_skew, clamp01, mad, median, quartiles

WEIGHTS: dict[str, float] = {
    "regularity": 0.30,
    "coverage": 0.15,
    "persistence": 0.20,
    "symmetry": 0.10,
    "size": 0.25,
}
PERSISTENCE_CAP = 12 * 3600.0
SKEW_FLOOR = 0.01

Key = tuple[str, str, int, str]


@dataclass(frozen=True)
class Settings:
    min_connections: int = 12
    merge_window: float = 1.0
    min_score: float = 0.70
    max_prevalence: int | None = None

    def __post_init__(self) -> None:
        if self.max_prevalence is not None and self.max_prevalence < 1:
            raise ValueError("max_prevalence must be at least 1")
        if self.min_connections < 4:
            raise ValueError("min_connections must be at least 4")
        if self.merge_window < 0:
            raise ValueError("merge_window cannot be negative")
        if not 0.0 <= self.min_score <= 1.0:
            raise ValueError("min_score must be between 0 and 1")


@dataclass(frozen=True)
class Component:
    name: str
    score: float
    weight: float
    detail: str


@dataclass(frozen=True)
class Beacon:
    src: str
    dst: str
    dport: int
    proto: str
    connections: int
    first: float
    last: float
    period: float
    jitter: float
    score: float
    components: tuple[Component, ...]
    prevalence: int = 1

    @property
    def key(self) -> Key:
        return (self.src, self.dst, self.dport, self.proto)

    @property
    def level(self) -> str:
        return "high" if self.score >= 0.85 else "medium"


@dataclass
class Report:
    settings: Settings
    flows: int = 0
    first: float | None = None
    last: float | None = None
    pairs: int = 0
    evaluated: int = 0
    allowlisted_pairs: int = 0
    allowlisted_flows: int = 0
    prevalent_pairs: int = 0
    beacons: list[Beacon] = field(default_factory=list)


def fmt_duration(seconds: float) -> str:
    s = round(seconds)
    if seconds < 60:
        return f"{seconds:.1f}s" if seconds < 10 else f"{s}s"
    if s < 3600:
        return f"{s // 60}m {s % 60:02d}s"
    if s < 86400:
        return f"{s // 3600}h {s % 3600 // 60:02d}m"
    return f"{s // 86400}d {s % 86400 // 3600:02d}h"


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _dedupe(
    points: list[tuple[float, int | None]], window: float
) -> list[tuple[float, int | None]]:
    """Collapse connections that start within ``window`` seconds of the last kept one.

    A check-in that opens two sockets at once is one check-in, and duplicates
    would otherwise put zero-length gaps into the interval statistics.
    """
    points.sort(key=lambda p: p[0])
    kept: list[tuple[float, int | None]] = []
    for ts, size in points:
        if kept and ts - kept[-1][0] < window:
            continue
        kept.append((ts, size))
    return kept


def persistence_reference(window: float) -> float:
    """Seconds of activity that earn full persistence for a capture of ``window`` seconds."""
    return max(1.0, min(window / 2, PERSISTENCE_CAP))


def score_pair(
    key: Key,
    points: list[tuple[float, int | None]],
    settings: Settings,
    window: float | None = None,
) -> Beacon | None:
    """Score one pair.

    ``window`` is the length of the whole capture; without it the pair's own span is used.
    """
    kept = _dedupe(points, settings.merge_window)
    n = len(kept)
    if n < settings.min_connections:
        return None
    times = [t for t, _ in kept]
    intervals = [b - a for a, b in pairwise(times)]
    q1, q2, q3 = quartiles(intervals)
    if q2 <= 0:
        return None
    spread = mad(intervals, q2)
    span = times[-1] - times[0]
    jitter = spread / q2
    # When the middle half of the gaps is narrower than 1 % of the median, there is
    # no shape left to be skewed: what remains is clock resolution and float noise.
    skew = bowley_skew(q1, q2, q3) if q3 - q1 > SKEW_FLOOR * q2 else 0.0
    steady = span / q2
    capture = span if window is None else window
    reference = persistence_reference(capture)

    comps = [
        Component(
            "regularity",
            clamp01(1 - jitter),
            WEIGHTS["regularity"],
            f"median gap {fmt_duration(q2)}, MAD {fmt_duration(spread)} "
            f"({jitter:.0%} of the median)",
        ),
        Component(
            "coverage",
            clamp01((n - 1) / steady),
            WEIGHTS["coverage"],
            f"{n - 1} gaps over {fmt_duration(span)}; a steady {fmt_duration(q2)} rhythm "
            f"would give {steady:.0f}",
        ),
        Component(
            "persistence",
            clamp01(span / reference),
            WEIGHTS["persistence"],
            f"active for {fmt_duration(span)} of a {fmt_duration(capture)} capture; "
            f"{fmt_duration(reference)} earns full marks",
        ),
        Component(
            "symmetry",
            clamp01(1 - abs(skew)),
            WEIGHTS["symmetry"],
            f"Bowley skew of the gaps {skew:+.2f} (0 = symmetric)",
        ),
    ]
    sizes = [s for _, s in kept if s is not None]
    if len(sizes) * 2 >= n:
        med = median(sizes)
        dev = mad(sizes, med)
        # A zero median means at least half the check-ins sent nothing, so the MAD is 0 too.
        size_score = 1.0 if med == 0 else clamp01(1 - dev / med)
        comps.append(
            Component(
                "size",
                size_score,
                WEIGHTS["size"],
                f"median {med:,.0f} B sent, MAD {dev:,.0f} B",
            )
        )
    total_weight = sum(c.weight for c in comps)
    score = sum(c.score * c.weight for c in comps) / total_weight
    return Beacon(
        src=key[0],
        dst=key[1],
        dport=key[2],
        proto=key[3],
        connections=n,
        first=times[0],
        last=times[-1],
        period=q2,
        jitter=jitter,
        score=round(score, 3),
        components=tuple(comps),
    )


def analyze(
    flows: Iterable[Flow], settings: Settings | None = None, allowlist: Allowlist | None = None
) -> Report:
    settings = settings or Settings()
    report = Report(settings=settings)
    groups: dict[Key, list[tuple[float, int | None]]] = {}
    lo, hi = float("inf"), float("-inf")
    for f in flows:
        report.flows += 1
        if f.ts < lo:
            lo = f.ts
        if f.ts > hi:
            hi = f.ts
        key = (f.src, f.dst, f.dport, f.proto)
        bucket = groups.get(key)
        if bucket is None:
            bucket = groups[key] = []
        bucket.append((f.ts, f.orig_bytes))
    report.pairs = len(groups)
    if report.flows:
        report.first, report.last = lo, hi
    window = hi - lo if report.flows else 0.0
    sources: dict[tuple[str, int, str], int] = {}
    for _src, dst, dport, proto in groups:
        sources[(dst, dport, proto)] = sources.get((dst, dport, proto), 0) + 1

    allowed: dict[tuple[str, int], bool] = {}
    for key, points in groups.items():
        if allowlist:
            dest = (key[1], key[2])
            hit = allowed.get(dest)
            if hit is None:
                hit = allowed[dest] = allowlist.match(*dest) is not None
            if hit:
                report.allowlisted_pairs += 1
                report.allowlisted_flows += len(points)
                continue
        if len(points) < settings.min_connections:
            continue
        prevalence = sources[(key[1], key[2], key[3])]
        if settings.max_prevalence is not None and prevalence > settings.max_prevalence:
            report.prevalent_pairs += 1
            continue
        beacon = score_pair(key, points, settings, window)
        if beacon is None:
            continue
        report.evaluated += 1
        if beacon.score >= settings.min_score:
            report.beacons.append(replace(beacon, prevalence=prevalence))
    report.beacons.sort(key=lambda b: (-b.score, -b.connections, b.key))
    return report
