"""Read connection records from Zeek conn.log (TSV or JSON) and CSV.

Every reader yields :class:`Flow` objects and counts the lines it could not use
in a :class:`ParseStats`, so one bad line never stops an analysis and never goes
unreported.
"""

from __future__ import annotations

import csv
import gzip
import io
import itertools
import json
import sys
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

FORMATS = ("auto", "zeek", "zeek-json", "csv")


@dataclass(frozen=True, slots=True)
class Flow:
    ts: float
    src: str
    dst: str
    dport: int
    proto: str
    orig_bytes: int | None = None


@dataclass
class ParseStats:
    lines: int = 0
    flows: int = 0
    skipped: int = 0
    examples: list[str] = field(default_factory=list)

    def skip(self, where: str, why: str) -> None:
        self.skipped += 1
        if len(self.examples) < 5:
            self.examples.append(f"{where}: {why}")


class FormatError(ValueError):
    """The input cannot be read at all (as opposed to a single bad line)."""


def parse_ts(value: str | float | int) -> float:
    """Epoch seconds, or an ISO 8601 time (naive times are taken as UTC)."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _port(value: object) -> int:
    port = int(str(value).strip())
    if not 0 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return port


def _bytes(value: object) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    if text in ("", "-", "(empty)"):
        return None
    n = int(float(text))
    if n < 0:
        raise ValueError(f"negative byte count: {n}")
    return n


def _flow(ts: object, src: object, dst: object, dport: object, proto: object, size: object) -> Flow:
    if ts is None or src is None or dst is None or dport is None:
        raise ValueError("missing timestamp, source, destination or port")
    src_s, dst_s = str(src).strip(), str(dst).strip()
    if src_s in ("", "-") or dst_s in ("", "-"):
        raise ValueError("empty source or destination")
    proto_s = str(proto).strip().lower() if proto not in (None, "", "-") else "tcp"
    return Flow(
        ts=parse_ts(ts),  # type: ignore[arg-type]
        src=sys.intern(src_s),
        dst=sys.intern(dst_s),
        dport=_port(dport),
        proto=sys.intern(proto_s),
        orig_bytes=_bytes(size),
    )


def read_zeek(lines: Iterable[str], stats: ParseStats, name: str = "<input>") -> Iterator[Flow]:
    sep = "\t"
    index: dict[str, int] | None = None
    width = 0
    for no, raw in enumerate(lines, 1):
        stats.lines += 1
        line = raw.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#separator"):
                parts = line.split(" ", 1)
                if len(parts) == 2:
                    sep = parts[1].encode("ascii", "replace").decode("unicode_escape")
            elif line.startswith("#fields"):
                names = line.split(sep)[1:]
                index = {n: i for i, n in enumerate(names)}
                width = len(names)
                missing = {"ts", "id.orig_h", "id.resp_h", "id.resp_p"} - index.keys()
                if missing:
                    raise FormatError(f"{name}: #fields has no {', '.join(sorted(missing))}")
            continue
        if index is None:
            stats.skip(f"{name}:{no}", "data line before the #fields header")
            continue
        cols = line.split(sep)
        if len(cols) != width:
            stats.skip(f"{name}:{no}", f"expected {width} fields, found {len(cols)}")
            continue

        def col(key: str, cols: list[str] = cols, index: dict[str, int] = index) -> str | None:
            i = index.get(key)
            return None if i is None else cols[i]

        try:
            flow = _flow(
                col("ts"),
                col("id.orig_h"),
                col("id.resp_h"),
                col("id.resp_p"),
                col("proto"),
                col("orig_bytes"),
            )
        except (ValueError, OverflowError) as exc:
            stats.skip(f"{name}:{no}", str(exc))
            continue
        stats.flows += 1
        yield flow


def read_zeek_json(
    lines: Iterable[str], stats: ParseStats, name: str = "<input>"
) -> Iterator[Flow]:
    for no, raw in enumerate(lines, 1):
        stats.lines += 1
        line = raw.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
            if not isinstance(rec, dict):
                raise ValueError("line is not a JSON object")
            flow = _flow(
                rec.get("ts"),
                rec.get("id.orig_h"),
                rec.get("id.resp_h"),
                rec.get("id.resp_p"),
                rec.get("proto"),
                rec.get("orig_bytes"),
            )
        except (ValueError, OverflowError, TypeError) as exc:
            stats.skip(f"{name}:{no}", str(exc))
            continue
        stats.flows += 1
        yield flow


_CSV_COLUMNS = {
    "ts": ("ts", "time", "timestamp", "start", "start_time"),
    "src": ("src", "src_ip", "source", "source_ip", "id.orig_h", "client"),
    "dst": ("dst", "dst_ip", "destination", "destination_ip", "id.resp_h", "server", "host"),
    "dport": ("dport", "dst_port", "destination_port", "port", "id.resp_p"),
    "proto": ("proto", "protocol", "transport"),
    "bytes": ("orig_bytes", "bytes_out", "sent_bytes", "bytes", "src_bytes"),
}


def read_csv(lines: Iterable[str], stats: ParseStats, name: str = "<input>") -> Iterator[Flow]:
    counted = _counting(lines, stats)
    reader = csv.reader(counted)
    header = next(reader, None)
    if header is None:
        return
    normalized = [h.strip().lower() for h in header]
    cols: dict[str, int] = {}
    for key, aliases in _CSV_COLUMNS.items():
        for alias in aliases:
            if alias in normalized:
                cols[key] = normalized.index(alias)
                break
    missing = {"ts", "src", "dst", "dport"} - cols.keys()
    if missing:
        raise FormatError(
            f"{name}: CSV header needs columns for {', '.join(sorted(missing))} "
            f"(found: {', '.join(normalized)})"
        )
    for row in reader:
        no = reader.line_num
        if not row or all(not c.strip() for c in row):
            continue
        if len(row) != len(normalized):
            stats.skip(f"{name}:{no}", f"expected {len(normalized)} columns, found {len(row)}")
            continue

        def get(key: str, row: list[str] = row) -> str | None:
            i = cols.get(key)
            return None if i is None else row[i]

        try:
            flow = _flow(
                get("ts"), get("src"), get("dst"), get("dport"), get("proto"), get("bytes")
            )
        except (ValueError, OverflowError) as exc:
            stats.skip(f"{name}:{no}", str(exc))
            continue
        stats.flows += 1
        yield flow


def _counting(lines: Iterable[str], stats: ParseStats) -> Iterator[str]:
    for line in lines:
        stats.lines += 1
        yield line


def detect_format(first_line: str) -> str:
    stripped = first_line.lstrip("\ufeff").strip()
    if stripped.startswith("#separator") or stripped.startswith("#fields"):
        return "zeek"
    if stripped.startswith("{"):
        return "zeek-json"
    return "csv"


def read_flows(
    lines: Iterable[str], stats: ParseStats, fmt: str = "auto", name: str = "<input>"
) -> Iterator[Flow]:
    if fmt not in FORMATS:
        raise FormatError(f"unknown input format {fmt!r}")
    it = iter(lines)
    if fmt == "auto":
        head: list[str] = []
        for line in it:
            head.append(line)
            if line.strip():
                break
        if not head or not head[-1].strip():
            stats.lines += len(head)
            return
        fmt = detect_format(head[-1])
        if head:
            head[0] = head[0].lstrip("\ufeff")
        it = itertools.chain(head, it)
    reader = {"zeek": read_zeek, "zeek-json": read_zeek_json, "csv": read_csv}[fmt]
    yield from reader(it, stats, name)


@contextmanager
def open_text(path: str) -> Iterator[TextIO]:
    """Open a path for reading; ``-`` is standard input and ``*.gz`` is decompressed."""
    if path == "-":
        yield sys.stdin
        return
    p = Path(path)
    if p.suffix == ".gz":
        with gzip.open(p, "rb") as raw:
            yield io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")
        return
    with p.open(encoding="utf-8", errors="replace", newline="") as fh:
        yield fh
