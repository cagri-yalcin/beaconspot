"""Command line: ``beaconspot scan`` and ``beaconspot synth``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path

from . import __version__
from .allow import Allowlist, parse_entry
from .flows import FORMATS, Flow, FormatError, ParseStats, open_text, read_flows
from .output import render_csv, render_json, render_text
from .score import Settings, analyze
from .synth import generate, iter_log, truth_json

EXIT_OK, EXIT_FOUND, EXIT_ERROR = 0, 1, 2


def _score(text: str) -> float:
    value = float(text)
    if not 0.0 <= value <= 1.0:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="beaconspot",
        description="Find command-and-control beaconing in Zeek conn.log, JSON or CSV flow logs.",
    )
    p.add_argument("--version", action="version", version=f"beaconspot {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="score connection pairs for beaconing")
    scan.add_argument(
        "files", nargs="+", help="conn.log, conn.log.gz, JSON lines or CSV; - for stdin"
    )
    scan.add_argument("--input-format", choices=FORMATS, default="auto")
    scan.add_argument("-f", "--format", choices=("text", "json", "csv"), default="text")
    scan.add_argument("-o", "--output", help="write to a file instead of standard output")
    scan.add_argument(
        "--min-score", type=_score, default=0.70, help="report pairs at or above this (0.70)"
    )
    scan.add_argument(
        "--min-connections", type=int, default=12, help="ignore pairs with fewer (12)"
    )
    scan.add_argument(
        "--merge-window",
        type=float,
        default=1.0,
        help="connections this close (seconds) count as one check-in (1.0)",
    )
    scan.add_argument(
        "--allowlist", action="append", default=[], help="file of destinations to skip"
    )
    scan.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="DEST",
        help="skip a destination: IP, CIDR, :PORT, IP:PORT",
    )
    scan.add_argument(
        "--max-prevalence",
        type=int,
        metavar="N",
        help="skip destinations reached by more than N internal hosts (off; can hide a worm)",
    )
    scan.add_argument("--top", type=int, help="show only the N highest scores")
    scan.add_argument(
        "--explain", action="store_true", help="show the numbers behind every component"
    )
    scan.add_argument(
        "--fail-on",
        type=_score,
        metavar="SCORE",
        help="exit 1 if any pair scores at or above SCORE",
    )

    synth = sub.add_parser("synth", help="write a synthetic conn.log with a ground truth")
    synth.add_argument("-o", "--output", required=True, help="conn.log to write")
    synth.add_argument("--truth", help="also write the ground truth as JSON")
    synth.add_argument("--hosts", type=int, default=60)
    synth.add_argument("--hours", type=float, default=24.0)
    synth.add_argument("--seed", type=int, default=7)
    return p


def _flows(paths: Sequence[str], fmt: str, stats: ParseStats) -> Iterator[Flow]:
    for path in paths:
        with open_text(path) as fh:
            yield from read_flows(fh, stats, fmt, name=path)


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8", newline="")
    else:
        sys.stdout.write(text)


def cmd_scan(args: argparse.Namespace) -> int:
    settings = Settings(
        min_connections=args.min_connections,
        merge_window=args.merge_window,
        min_score=args.min_score,
        max_prevalence=args.max_prevalence,
    )
    allow = Allowlist()
    for path in args.allowlist:
        with open(path, encoding="utf-8") as fh:
            allow.entries.extend(Allowlist.from_lines(fh, path).entries)
    for spec in args.ignore:
        allow.entries.append(parse_entry(spec))
    stats = ParseStats()
    report = analyze(_flows(args.files, args.input_format, stats), settings, allow)
    top_score = report.beacons[0].score if report.beacons else 0.0
    if args.top is not None:
        report.beacons = report.beacons[: max(0, args.top)]
    if args.format == "json":
        text = render_json(report, stats)
    elif args.format == "csv":
        text = render_csv(report)
    else:
        color = not args.output and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        text = render_text(report, stats, explain=args.explain, color=color)
    _write(text, args.output)
    if args.fail_on is not None and report.beacons and top_score >= args.fail_on:
        return EXIT_FOUND
    return EXIT_OK


def cmd_synth(args: argparse.Namespace) -> int:
    lines, truth = generate(hosts=args.hosts, hours=args.hours, seed=args.seed)
    with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
        fh.writelines(iter_log(lines))
    if args.truth:
        Path(args.truth).write_text(
            json.dumps(truth_json(truth), indent=2) + "\n", encoding="utf-8"
        )
    print(f"wrote {len(lines):,} connections to {args.output}", file=sys.stderr)
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            return cmd_scan(args)
        return cmd_synth(args)
    except (FormatError, ValueError, OSError) as exc:
        print(f"beaconspot: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
