"""Measure detection quality and speed on a synthetic day with a known ground truth.

    python scripts/benchmark.py                 # 300 hosts, 24 h
    python scripts/benchmark.py --hosts 60      # quick run (CI)

Nothing here touches a real network: the data comes from ``beaconspot.synth``.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from beaconspot.allow import Allowlist  # noqa: E402
from beaconspot.flows import ParseStats, read_flows  # noqa: E402
from beaconspot.score import Settings, analyze  # noqa: E402
from beaconspot.synth import generate, iter_log  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hosts", type=int, default=300)
    ap.add_argument("--hours", type=float, default=24.0)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    lines, truth = generate(hosts=args.hosts, hours=args.hours, seed=args.seed)
    text = "".join(iter_log(lines))
    beacons = {(t.src, t.dst, t.dport, t.proto): t.note for t in truth if t.label == "beacon"}
    allow_file = ROOT / "examples" / "allowlist.txt"
    allow = Allowlist.from_lines(
        allow_file.read_text(encoding="utf-8").splitlines(), str(allow_file)
    )

    print(
        f"connections     {len(lines):,}  ({len(text) / 1e6:.1f} MB, {args.hosts} hosts, {args.hours:g} h)"
    )
    failed = False
    for label, allowlist in (("without allowlist", None), ("with examples/allowlist.txt", allow)):
        stats = ParseStats()
        t0 = time.perf_counter()
        report = analyze(
            read_flows(text.splitlines(keepends=True), stats),
            Settings(min_score=0.0),
            allowlist,
        )
        elapsed = time.perf_counter() - t0
        ranked = report.beacons
        print(f"\n[{label}]  {elapsed:.2f} s  ({report.flows / elapsed:,.0f} flows/s)")
        print(f"pairs           {report.pairs:,}  scored {report.evaluated:,}")
        for threshold in (0.70, 0.85):
            hits = [b for b in ranked if b.score >= threshold]
            tp = sum(b.key in beacons for b in hits)
            precision = tp / len(hits) if hits else 1.0
            print(
                f"score >= {threshold:.2f}   {len(hits):>4} reported  {tp}/{len(beacons)} implants  "
                f"precision {precision:.2f}"
            )
        best_noise = next((b for b in ranked if b.key not in beacons), None)
        for rank, b in enumerate(ranked, 1):
            if b.key in beacons:
                print(f"  #{rank:<4} {b.score:.3f}  {beacons[b.key]}")
        if best_noise:
            print(
                f"  best non-implant: {best_noise.score:.3f}  {best_noise.dst}:{best_noise.dport}"
            )
        found = {b.key for b in ranked if b.score >= 0.85}
        if allowlist is not None and not set(beacons) <= found:
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
