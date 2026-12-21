from __future__ import annotations

import gzip
from pathlib import Path

import pytest

from beaconspot.flows import (
    Flow,
    FormatError,
    ParseStats,
    detect_format,
    open_text,
    parse_ts,
    read_flows,
)

ZEEK = (
    "#separator \\x09\n"
    "#path\tconn\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\n"
    "1767225600.5\tC1\t10.0.0.5\t50000\t203.0.113.9\t443\ttcp\t312\n"
    "1767225660.5\tC2\t10.0.0.5\t50001\t203.0.113.9\t443\ttcp\t-\n"
    "1767225720.5\tC3\t10.0.0.5\t50002\t203.0.113.9\n"
    "1767225780.5\tC4\t10.0.0.5\t50003\t203.0.113.9\t99999\ttcp\t1\n"
    "#close\t2026-01-02-00-00-00\n"
)


def read(text: str, fmt: str = "auto") -> tuple[list[Flow], ParseStats]:
    stats = ParseStats()
    flows = list(read_flows(text.splitlines(keepends=True), stats, fmt, name="t"))
    return flows, stats


def test_zeek_tsv() -> None:
    flows, stats = read(ZEEK)
    assert flows == [
        Flow(1767225600.5, "10.0.0.5", "203.0.113.9", 443, "tcp", 312),
        Flow(1767225660.5, "10.0.0.5", "203.0.113.9", 443, "tcp", None),
    ]
    assert stats.flows == 2
    assert stats.skipped == 2
    assert any("expected 8 fields" in e for e in stats.examples)
    assert any("port out of range" in e for e in stats.examples)
    assert stats.examples[0].startswith("t:7:")


def test_zeek_custom_separator() -> None:
    text = (
        "#separator \\x7c\n#fields|ts|id.orig_h|id.resp_h|id.resp_p|proto\n"
        "10|10.0.0.1|192.0.2.1|80|tcp\n"
    )
    flows, _ = read(text)
    assert flows == [Flow(10.0, "10.0.0.1", "192.0.2.1", 80, "tcp")]


def test_zeek_without_required_fields_is_a_format_error() -> None:
    with pytest.raises(FormatError, match=r"id\.resp_p"):
        read("#fields\tts\tid.orig_h\tid.resp_h\n1\t10.0.0.1\t192.0.2.1\n")


def test_zeek_data_before_header_is_skipped() -> None:
    flows, stats = read("1\t2\t3\n", fmt="zeek")
    assert flows == []
    assert "before the #fields header" in stats.examples[0]


def test_zeek_json_lines() -> None:
    text = (
        '{"ts": 1767225600.25, "id.orig_h": "10.0.0.5", "id.resp_h": "192.0.2.7", '
        '"id.resp_p": 53, "proto": "udp", "orig_bytes": 40}\n'
        "\n"
        '{"ts": "2026-01-01T00:01:00Z", "id.orig_h": "10.0.0.5", "id.resp_h": "192.0.2.7", '
        '"id.resp_p": 53, "proto": "udp"}\n'
        "[1, 2]\n"
        "{not json\n"
        '{"ts": 1, "id.orig_h": "10.0.0.5", "id.resp_h": "-", "id.resp_p": 1}\n'
    )
    flows, stats = read(text)
    assert [f.ts for f in flows] == [1767225600.25, 1767225660.0]
    assert flows[0].orig_bytes == 40 and flows[1].orig_bytes is None
    assert stats.skipped == 3


def test_csv_with_aliases_bom_and_iso_times() -> None:
    text = (
        "\ufeffTimestamp,Source_IP,Destination,Dst_Port,Protocol,Bytes_Out\n"
        "2026-01-01T00:00:00,10.0.0.5,updates.example.com,443,TCP,120\n"
        "2026-01-01T00:05:00+00:00,10.0.0.5,updates.example.com,443,,\n"
        ",,,,,\n"
        "2026-01-01T00:10:00,10.0.0.5,updates.example.com,443,tcp\n"
        "yesterday,10.0.0.5,updates.example.com,443,tcp,1\n"
        "2026-01-01T00:10:00,10.0.0.5,updates.example.com,443,tcp,-4\n"
    )
    flows, stats = read(text)
    assert [(f.dst, f.proto, f.orig_bytes) for f in flows] == [
        ("updates.example.com", "tcp", 120),
        ("updates.example.com", "tcp", None),
    ]
    assert flows[1].ts - flows[0].ts == 300
    assert stats.skipped == 3


def test_csv_missing_columns() -> None:
    with pytest.raises(FormatError, match="dport"):
        read("ts,src,dst\n1,a,b\n")


def test_empty_inputs() -> None:
    assert read("") == ([], ParseStats())
    flows, stats = read("\n\n")
    assert flows == [] and stats.lines == 2
    assert read("", fmt="csv")[0] == []


def test_unknown_format() -> None:
    with pytest.raises(FormatError):
        read("x", fmt="pcap")


@pytest.mark.parametrize(
    ("line", "fmt"),
    [
        ("#separator \\x09", "zeek"),
        ("#fields\tts", "zeek"),
        ('{"ts": 1}', "zeek-json"),
        ("ts,src", "csv"),
    ],
)
def test_detect_format(line: str, fmt: str) -> None:
    assert detect_format(line) == fmt


def test_parse_ts() -> None:
    assert parse_ts(5) == 5.0
    assert parse_ts("1767225600") == 1767225600.0
    assert parse_ts("2026-01-01T00:00:00Z") == 1767225600.0
    assert parse_ts("2026-01-01T03:00:00+03:00") == 1767225600.0
    with pytest.raises(ValueError):
        parse_ts("soon")


def test_open_text_reads_gzip_and_plain(tmp_path: Path) -> None:
    plain = tmp_path / "conn.log"
    plain.write_text(ZEEK, encoding="utf-8")
    packed = tmp_path / "conn.log.gz"
    with gzip.open(packed, "wt", encoding="utf-8") as fh:
        fh.write(ZEEK)
    for path in (plain, packed):
        with open_text(str(path)) as fh:
            assert len(list(read_flows(fh, ParseStats()))) == 2
