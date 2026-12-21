"""Synthetic Zeek conn.log with a ground truth, for demos, tests and the benchmark.

Nothing here comes from a real network. Internal hosts are in 10.0.0.0/16 and
every external address is in the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24), so the file is safe to publish.

What is in the day:

* browsing: bursts of HTTPS connections during working hours, to a few hundred
  destinations, some shared by many hosts;
* a chatty collaboration app that polls about once a minute with a random
  extra delay;
* NTP every 1024 s and a patch agent every hour (periodic on purpose);
* five implants, from an easy one (60 s, no jitter) to a hard one (15 min,
  ±50 % jitter) and a low-and-slow one (1 h, 24 check-ins).
"""

from __future__ import annotations

import math
import random
from collections.abc import Iterator
from dataclasses import asdict, dataclass

HEADER = (
    "#separator \\x09\n"
    "#set_separator\t,\n"
    "#empty_field\t(empty)\n"
    "#unset_field\t-\n"
    "#path\tconn\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
    "duration\torig_bytes\tresp_bytes\tconn_state\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\n"
)

DAY_START = 1_767_225_600.0  # 2026-01-01T00:00:00Z


@dataclass(frozen=True)
class Truth:
    src: str
    dst: str
    dport: int
    proto: str
    label: str  # "beacon" or "benign-periodic"
    note: str


@dataclass(frozen=True)
class Implant:
    period: float
    jitter: float  # uniform +- fraction of the period
    size: int
    size_noise: int
    dport: int
    proto: str
    note: str
    office_hours_only: bool = False


IMPLANTS = (
    Implant(60, 0.0, 312, 0, 443, "tcp", "60 s, no jitter, fixed size"),
    Implant(300, 0.20, 410, 12, 8443, "tcp", "5 min, +-20 % jitter"),
    Implant(900, 0.50, 540, 30, 443, "tcp", "15 min, +-50 % jitter"),
    Implant(3600, 0.10, 280, 8, 80, "tcp", "1 h low-and-slow, 24 check-ins"),
    Implant(45, 0.10, 96, 4, 53, "udp", "45 s over DNS, only while the user is at work", True),
)


def _ip_internal(i: int) -> str:
    return f"10.0.{i // 250}.{i % 250 + 2}"


def _ip_external(i: int) -> str:
    block = ("192.0.2", "198.51.100", "203.0.113")[i % 3]
    return f"{block}.{i // 3 % 250 + 2}"


def generate(
    hosts: int = 60, hours: float = 24.0, seed: int = 7, start: float = DAY_START
) -> tuple[list[str], list[Truth]]:
    """Return (conn.log lines without the header, ground truth)."""
    if hosts < 6:
        raise ValueError("need at least 6 hosts (5 implants and some clean ones)")
    rng = random.Random(seed)
    end = start + hours * 3600
    rows: list[tuple[float, str, str, int, str, int, int]] = []
    truth: list[Truth] = []

    def add(ts: float, src: str, dst: str, dport: int, proto: str, sent: int) -> None:
        if start <= ts < end:
            recv = max(0, int(rng.lognormvariate(7.5, 1.6))) if proto == "tcp" else sent * 2
            rows.append((ts, src, dst, dport, proto, max(0, sent), recv))

    def office(ts: float) -> bool:
        hour = (ts - start) / 3600 % 24
        return 8 <= hour < 18

    popular = [_ip_external(i) for i in range(30)]
    long_tail = [_ip_external(i) for i in range(30, 600)]
    chat_server = "203.0.113.200"
    ntp_server = "203.0.113.123"
    patch_server = "198.51.100.10"
    c2 = [_ip_external(700 + 7 * k) for k in range(len(IMPLANTS))]

    for h in range(hosts):
        src = _ip_internal(h)
        # Browsing sessions: Poisson starts in office hours, each a burst.
        t = start + rng.expovariate(1 / 1800)
        while t < end:
            if office(t):
                dst = rng.choice(popular) if rng.random() < 0.6 else rng.choice(long_tail)
                u = t
                for _ in range(rng.randint(3, 40)):
                    add(u, src, dst, 443, "tcp", int(rng.lognormvariate(6.5, 1.3)))
                    u += rng.expovariate(1 / 6)
            t += rng.expovariate(1 / 1500)
        # Collaboration app on two thirds of the hosts.
        if h % 3:
            t = start + 8 * 3600 + rng.uniform(0, 3600)
            while t < start + 18 * 3600:
                add(t, src, chat_server, 443, "tcp", int(rng.lognormvariate(6.0, 0.8)))
                t += 30 + rng.expovariate(1 / 30)
        # NTP and the patch agent on every host, periodic by design.
        t = start + rng.uniform(0, 1024)
        while t < end:
            add(t, src, ntp_server, 123, "udp", 48)
            t += 1024
        t = start + rng.uniform(0, 3600)
        while t < end:
            add(t, src, patch_server, 443, "tcp", int(rng.lognormvariate(8, 1.2)))
            t += 3600 + rng.uniform(-30, 30)
    truth.append(Truth("*", ntp_server, 123, "udp", "benign-periodic", "NTP every 1024 s"))
    truth.append(Truth("*", patch_server, 443, "tcp", "benign-periodic", "patch agent, hourly"))

    victims = rng.sample(range(hosts), len(IMPLANTS))
    for implant, victim, server in zip(IMPLANTS, victims, c2, strict=True):
        src = _ip_internal(victim)
        t = start + rng.uniform(0, implant.period)
        while t < end:
            if not implant.office_hours_only or office(t):
                size = implant.size + rng.randint(-implant.size_noise, implant.size_noise)
                if rng.random() < 0.03:  # occasional tasking: a bigger upload
                    size *= 20
                add(t, src, server, implant.dport, implant.proto, size)
            t += implant.period * (1 + rng.uniform(-implant.jitter, implant.jitter))
        truth.append(Truth(src, server, implant.dport, implant.proto, "beacon", implant.note))

    rows.sort()
    lines = []
    for i, (ts, src, dst, dport, proto, sent, recv) in enumerate(rows):
        service = {53: "dns", 123: "ntp", 80: "http"}.get(dport, "ssl" if proto == "tcp" else "-")
        duration = f"{min(30.0, math.log1p(recv) / 20):.6f}"
        uid = f"C{rng.getrandbits(60):015x}"
        lines.append(
            f"{ts:.6f}\t{uid}\t{src}\t{49152 + i % 16000}\t{dst}\t{dport}\t{proto}\t{service}\t"
            f"{duration}\t{sent}\t{recv}\tSF\n"
        )
    return lines, truth


def iter_log(lines: list[str]) -> Iterator[str]:
    yield HEADER
    yield from lines
    yield "#close\t2026-01-02-00-00-00\n"


def truth_json(truth: list[Truth]) -> list[dict[str, object]]:
    return [asdict(t) for t in truth]
