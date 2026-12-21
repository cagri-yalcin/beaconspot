from __future__ import annotations

import pytest

from beaconspot.allow import Allowlist, parse_entry


@pytest.mark.parametrize(
    ("spec", "dst", "dport", "hit"),
    [
        ("203.0.113.123", "203.0.113.123", 9, True),
        ("203.0.113.123", "203.0.113.124", 9, False),
        ("10.0.0.0/8", "10.20.30.40", 443, True),
        (":123", "192.0.2.1", 123, True),
        (":123", "192.0.2.1", 124, False),
        ("198.51.100.10:443", "198.51.100.10", 443, True),
        ("198.51.100.10:443", "198.51.100.10", 80, False),
        ("[2001:db8::5]:443", "2001:db8::5", 443, True),
        ("[2001:db8::5]", "2001:db8::5", 80, True),
        ("2001:db8::/32", "2001:db8:1::1", 80, True),
        ("Updates.Example.com.", "updates.example.com", 443, True),
        ("updates.example.com:443", "updates.example.com", 80, False),
        ("10.0.0.0/8", "not-an-ip", 80, False),
        ("192.0.2.1  # comment", "192.0.2.1", 1, True),
    ],
)
def test_entries(spec: str, dst: str, dport: int, hit: bool) -> None:
    assert parse_entry(spec).matches(dst, dport) is hit


@pytest.mark.parametrize(
    "spec", ["", "# only a comment", ":http", ":70000", "[2001:db8::5", "[::1]x", "a b", "a/b/c"]
)
def test_bad_entries(spec: str) -> None:
    with pytest.raises(ValueError):
        parse_entry(spec)


def test_from_lines_reports_line_number() -> None:
    allow = Allowlist.from_lines(["# header", "", ":123", "192.0.2.0/24"])
    assert len(allow) == 2
    assert allow.match("192.0.2.77", 8080) is not None
    assert allow.match("198.51.100.1", 8080) is None
    with pytest.raises(ValueError, match=r"list.txt:2"):
        Allowlist.from_lines([":123", ":nope"], "list.txt")
