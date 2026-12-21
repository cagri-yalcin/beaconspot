"""Allowlist of destinations that are periodic on purpose (NTP, update servers, ...).

One entry per line or per ``--ignore`` option::

    203.0.113.123          # one address, any port
    10.0.0.0/8             # a network
    :123                   # any destination on port 123
    198.51.100.10:443      # one address and port
    [2001:db8::5]:443      # IPv6 with a port
    updates.example.com    # a host name (for CSV input that carries names)
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class Entry:
    network: Network | None = None
    host: str | None = None
    port: int | None = None
    text: str = ""

    def matches(self, dst: str, dport: int) -> bool:
        if self.port is not None and self.port != dport:
            return False
        if self.network is None and self.host is None:
            return True
        if self.host is not None:
            return dst.lower().rstrip(".") == self.host
        try:
            return ipaddress.ip_address(dst) in self.network  # type: ignore[operator]
        except ValueError:
            return False


def _port(text: str, spec: str) -> int:
    if not text.isdigit() or not 0 <= int(text) <= 65535:
        raise ValueError(f"bad port in allowlist entry {spec!r}")
    return int(text)


def parse_entry(spec: str) -> Entry:
    text = spec.split("#", 1)[0].strip()
    if not text:
        raise ValueError("empty allowlist entry")
    port: int | None = None
    target = text
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise ValueError(f"missing ']' in allowlist entry {spec!r}")
        target, rest = text[1:end], text[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"unexpected text after ']' in {spec!r}")
            port = _port(rest[1:], spec)
    elif text.startswith(":"):
        return Entry(port=_port(text[1:], spec), text=text)
    elif text.count(":") == 1:
        target, port_text = text.split(":")
        port = _port(port_text, spec)
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        host = target.lower().rstrip(".")
        if not host or any(c.isspace() for c in host) or "/" in host:
            raise ValueError(f"not an address, network or host name: {spec!r}") from None
        return Entry(host=host, port=port, text=text)
    return Entry(network=network, port=port, text=text)


class Allowlist:
    def __init__(self, entries: Iterable[Entry] = ()) -> None:
        self.entries = list(entries)

    @classmethod
    def from_lines(cls, lines: Iterable[str], source: str = "<allowlist>") -> Allowlist:
        entries = []
        for no, line in enumerate(lines, 1):
            if not line.split("#", 1)[0].strip():
                continue
            try:
                entries.append(parse_entry(line))
            except ValueError as exc:
                raise ValueError(f"{source}:{no}: {exc}") from None
        return cls(entries)

    def match(self, dst: str, dport: int) -> Entry | None:
        for entry in self.entries:
            if entry.matches(dst, dport):
                return entry
        return None

    def __len__(self) -> int:
        return len(self.entries)
