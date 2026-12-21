"""Render a :class:`Report` as text, JSON or CSV. Output is deterministic."""

from __future__ import annotations

import csv
import io
import json

from . import __version__
from .flows import ParseStats
from .score import WEIGHTS, Beacon, Report, fmt_duration, iso


def _endpoint(b: Beacon) -> str:
    host = f"[{b.dst}]" if ":" in b.dst else b.dst
    return f"{host}:{b.dport}/{b.proto}"


def summary(report: Report, parse: ParseStats) -> dict[str, object]:
    return {
        "flows": report.flows,
        "first_seen": iso(report.first) if report.first is not None else None,
        "last_seen": iso(report.last) if report.last is not None else None,
        "pairs": report.pairs,
        "pairs_evaluated": report.evaluated,
        "allowlisted_pairs": report.allowlisted_pairs,
        "allowlisted_flows": report.allowlisted_flows,
        "prevalent_pairs_skipped": report.prevalent_pairs,
        "max_prevalence": report.settings.max_prevalence,
        "lines_skipped": parse.skipped,
        "candidates": len(report.beacons),
        "min_score": report.settings.min_score,
        "min_connections": report.settings.min_connections,
    }


def render_text(
    report: Report, parse: ParseStats, explain: bool = False, color: bool = False
) -> str:
    def paint(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    out = io.StringIO()
    s = report.settings
    out.write(
        paint(f"BeaconSpot {__version__}", "1")
        + f" · {report.flows:,} flows · {report.pairs:,} pairs · "
        f"{report.evaluated:,} with ≥{s.min_connections} connections\n\n"
    )
    if not report.beacons:
        out.write(f"No pair scored {s.min_score:.2f} or more.\n")
    else:
        width = max(len(b.src) for b in report.beacons)
        dwidth = max(len(_endpoint(b)) for b in report.beacons)
        out.write(
            paint(
                f"{'SCORE':>5}  {'SOURCE':<{width}}    {'DESTINATION':<{dwidth}}  "
                f"{'CONNS':>5}  {'PERIOD':>8}  {'JITTER':>6}  SPAN\n",
                "2",
            )
        )
        for b in report.beacons:
            score = paint(f"{b.score:5.2f}", "1;31" if b.level == "high" else "1;33")
            out.write(
                f"{score}  {b.src:<{width}} →  {_endpoint(b):<{dwidth}}  {b.connections:>5,}  "
                f"{fmt_duration(b.period):>8}  {b.jitter:>6.0%}  {fmt_duration(b.last - b.first)}\n"
            )
            parts = " · ".join(f"{c.name} {c.score:.2f}" for c in b.components)
            if b.prevalence > 1:
                parts += f" · same destination from {b.prevalence} hosts"
            out.write(paint(f"{'':5}  {parts}\n", "2"))
            if explain:
                for c in b.components:
                    out.write(paint(f"{'':9}{c.name:<11} × {c.weight:.2f}  {c.detail}\n", "2"))
                if not any(c.name == "size" for c in b.components):
                    out.write(paint(f"{'':9}size: no byte counts in the input, left out\n", "2"))
    notes = [f"{len(report.beacons)} candidate(s) at score ≥ {s.min_score:.2f}"]
    if report.allowlisted_pairs:
        notes.append(
            f"{report.allowlisted_pairs:,} pair(s) allowlisted ({report.allowlisted_flows:,} flows)"
        )
    if report.prevalent_pairs:
        notes.append(
            f"{report.prevalent_pairs:,} pair(s) skipped: destination reached by more than "
            f"{s.max_prevalence} hosts"
        )
    if parse.skipped:
        notes.append(f"{parse.skipped:,} line(s) skipped")
    out.write("\n" + " · ".join(notes) + "\n")
    for example in parse.examples:
        out.write(paint(f"  skipped {example}\n", "2"))
    return out.getvalue()


def beacon_dict(b: Beacon) -> dict[str, object]:
    return {
        "score": b.score,
        "level": b.level,
        "src": b.src,
        "dst": b.dst,
        "dport": b.dport,
        "proto": b.proto,
        "connections": b.connections,
        "first_seen": iso(b.first),
        "last_seen": iso(b.last),
        "period_seconds": round(b.period, 3),
        "jitter": round(b.jitter, 4),
        "prevalence": b.prevalence,
        "components": [
            {"name": c.name, "score": round(c.score, 4), "weight": c.weight, "detail": c.detail}
            for c in b.components
        ],
    }


def render_json(report: Report, parse: ParseStats) -> str:
    doc = {
        "tool": "beaconspot",
        "version": __version__,
        "weights": WEIGHTS,
        "summary": summary(report, parse),
        "beacons": [beacon_dict(b) for b in report.beacons],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


CSV_FIELDS = [
    "score",
    "level",
    "src",
    "dst",
    "dport",
    "proto",
    "connections",
    "first_seen",
    "last_seen",
    "period_seconds",
    "jitter",
    "prevalence",
    *WEIGHTS,
]


def _csv_cell(value: object) -> object:
    # Values come from the input file; keep spreadsheet formulas out.
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def render_csv(report: Report) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CSV_FIELDS)
    for b in report.beacons:
        d = beacon_dict(b)
        comps = {c.name: round(c.score, 4) for c in b.components}
        row = [d[k] for k in CSV_FIELDS[: -len(WEIGHTS)]] + [comps.get(k, "") for k in WEIGHTS]
        writer.writerow([_csv_cell(v) for v in row])
    return out.getvalue()
