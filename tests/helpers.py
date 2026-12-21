from __future__ import annotations

import random

from beaconspot.flows import Flow

T0 = 1_767_225_600.0  # 2026-01-01T00:00:00Z


def periodic(
    n: int,
    period: float,
    *,
    jitter: float = 0.0,
    size: int | None = 300,
    src: str = "10.0.0.5",
    dst: str = "203.0.113.9",
    dport: int = 443,
    proto: str = "tcp",
    start: float = T0,
    seed: int = 1,
) -> list[Flow]:
    rng = random.Random(seed)
    out, t = [], start
    for _ in range(n):
        out.append(Flow(t, src, dst, dport, proto, size))
        t += period * (1 + rng.uniform(-jitter, jitter))
    return out


def bursty(
    n: int, *, src: str = "10.0.0.6", dst: str = "198.51.100.20", seed: int = 2, start: float = T0
) -> list[Flow]:
    """Human-like traffic: bursts of quick connections separated by long silences."""
    rng = random.Random(seed)
    out, t = [], start
    while len(out) < n:
        for _ in range(rng.randint(2, 8)):
            out.append(Flow(t, src, dst, 443, "tcp", int(rng.lognormvariate(6.5, 1.3))))
            t += rng.expovariate(1 / 4)
        t += rng.expovariate(1 / 1800)
    return out[:n]
