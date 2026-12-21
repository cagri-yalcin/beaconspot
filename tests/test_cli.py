from __future__ import annotations

import csv
import io
import ipaddress
import json
from pathlib import Path

import pytest

from beaconspot import __version__
from beaconspot.cli import main
from beaconspot.flows import ParseStats
from beaconspot.output import render_csv, render_text
from beaconspot.score import Settings, analyze
from beaconspot.synth import generate
from tests.helpers import periodic

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def day(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, list[dict[str, object]]]:
    tmp = tmp_path_factory.mktemp("day")
    log, truth = tmp / "conn.log", tmp / "truth.json"
    assert main(["synth", "-o", str(log), "--truth", str(truth), "--hosts", "20"]) == 0
    return log, json.loads(truth.read_text())


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_synth_ground_truth_is_found(
    day: tuple[Path, list[dict[str, object]]], capsys: pytest.CaptureFixture[str]
) -> None:
    log, truth = day
    code, out, _ = run(
        capsys,
        "scan",
        str(log),
        "--allowlist",
        str(ROOT / "examples/allowlist.txt"),
        "--min-score",
        "0.85",
        "-f",
        "json",
    )
    assert code == 0
    doc = json.loads(out)
    found = {(b["src"], b["dst"], b["dport"]) for b in doc["beacons"]}
    implants = {(t["src"], t["dst"], t["dport"]) for t in truth if t["label"] == "beacon"}
    assert found == implants
    assert doc["summary"]["allowlisted_pairs"] > 0
    assert doc["summary"]["first_seen"] == "2026-01-01T00:00:00Z" or doc["summary"][
        "first_seen"
    ].startswith("2026-01-01")


def test_synthetic_data_is_publishable(day: tuple[Path, list[dict[str, object]]]) -> None:
    """Only RFC 1918 and documentation addresses: nothing real can leak into the repo."""
    log, _ = day
    allowed = [
        ipaddress.ip_network(n)
        for n in ("10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ]
    for line in log.read_text().splitlines():
        if line.startswith("#"):
            continue
        cols = line.split("\t")
        for addr in (cols[2], cols[4]):
            assert any(ipaddress.ip_address(addr) in net for net in allowed), addr


def test_synth_is_deterministic() -> None:
    assert generate(hosts=8, hours=2, seed=3) == generate(hosts=8, hours=2, seed=3)
    with pytest.raises(ValueError):
        generate(hosts=2)


def test_scan_text_explain_and_top(
    day: tuple[Path, list[dict[str, object]]], capsys: pytest.CaptureFixture[str]
) -> None:
    log, _ = day
    code, out, _ = run(capsys, "scan", str(log), "--ignore", ":123", "--explain", "--top", "2")
    assert code == 0
    assert out.startswith(f"BeaconSpot {__version__}")
    assert out.count("→") == 2
    assert "regularity  × 0.30" in out and "earns full marks" in out
    assert "pair(s) allowlisted" in out
    assert "\033[" not in out


def test_scan_csv_to_file_and_fail_on(
    day: tuple[Path, list[dict[str, object]]], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log, _ = day
    target = tmp_path / "out.csv"
    code, out, _ = run(
        capsys, "scan", str(log), "-f", "csv", "-o", str(target), "--fail-on", "0.95"
    )
    assert code == 1 and out == ""
    rows = list(csv.DictReader(target.open()))
    assert rows and float(rows[0]["score"]) >= 0.95
    assert {"regularity", "persistence", "prevalence"} <= rows[0].keys()
    code, _, _ = run(
        capsys,
        "scan",
        str(log),
        "-f",
        "csv",
        "-o",
        str(target),
        "--fail-on",
        "1.0",
        "--ignore",
        "203.0.113.0/24",
        "--ignore",
        "198.51.100.0/24",
        "--ignore",
        "192.0.2.0/24",
    )
    assert code == 0


def test_scan_max_prevalence(
    day: tuple[Path, list[dict[str, object]]], capsys: pytest.CaptureFixture[str]
) -> None:
    log, _ = day
    code, out, _ = run(capsys, "scan", str(log), "--max-prevalence", "3", "-f", "json")
    assert code == 0
    doc = json.loads(out)
    assert doc["summary"]["prevalent_pairs_skipped"] > 0
    assert all(b["prevalence"] <= 3 for b in doc["beacons"])
    _, text, _ = run(capsys, "scan", str(log), "--max-prevalence", "3")
    assert "reached by more than 3 hosts" in text


def test_scan_stdin_csv(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = ["ts,src,dst,port,bytes"] + [
        f"{f.ts},{f.src},{f.dst},{f.dport},{f.orig_bytes}" for f in periodic(30, 120)
    ]
    lines.append("broken")
    monkeypatch.setattr("sys.stdin", io.StringIO("\n".join(lines) + "\n"))
    code, out, _ = run(capsys, "scan", "-")
    assert code == 0
    assert "203.0.113.9:443/tcp" in out and "1 line(s) skipped" in out
    assert "skipped -:32" in out


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["scan", "missing.log"], "No such file"),
        (["scan", "-", "--ignore", ":http"], "bad port"),
        (["scan", "-", "--min-connections", "2"], "min_connections"),
    ],
)
def test_errors_exit_2(
    argv: list[str],
    message: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    code, _, err = run(capsys, *argv)
    assert code == 2 and message in err


def test_bad_csv_header_and_allowlist_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "x.csv"
    bad.write_text("a,b\n1,2\n")
    code, _, err = run(capsys, "scan", str(bad))
    assert code == 2 and "CSV header" in err
    allow = tmp_path / "allow.txt"
    allow.write_text("# ok\nnot valid/x/y\n")
    code, _, err = run(capsys, "scan", str(bad), "--allowlist", str(allow))
    assert code == 2 and "allow.txt:2" in err


def test_min_score_argument_is_validated(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["scan", "-", "--min-score", "3"])
    assert "between 0 and 1" in capsys.readouterr().err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out


def test_render_text_variants() -> None:
    empty = analyze([], Settings())
    assert "No pair scored 0.70 or more." in render_text(empty, ParseStats())
    report = analyze(periodic(30, 60, size=None, dst="2001:db8::9"), Settings(min_score=0))
    text = render_text(report, ParseStats(), explain=True, color=True)
    assert "[2001:db8::9]:443/tcp" in text
    assert "no byte counts" in text
    assert "\033[1;31m" in text


def test_csv_neutralises_formulas() -> None:
    report = analyze(periodic(30, 60, dst="=HYPERLINK(1)", src="+cmd"), Settings(min_score=0))
    row = next(csv.DictReader(io.StringIO(render_csv(report))))
    assert row["dst"] == "'=HYPERLINK(1)" and row["src"] == "'+cmd"
