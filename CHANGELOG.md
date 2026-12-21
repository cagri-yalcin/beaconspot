# Changelog

## [0.1.0] - 2026-12-21

First release.

- `beaconspot scan`: scores every source → destination:port/protocol pair on
  five components (regularity, coverage, persistence, symmetry, size) and shows
  the numbers behind each one (`--explain`).
- Input: Zeek conn.log (TSV, any separator), Zeek JSON lines, CSV with common
  column names; `.gz` and standard input. Bad lines are skipped, counted and
  shown with line numbers.
- Allowlist file and `--ignore`: address, network, `:port`, `address:port`,
  IPv6 in brackets, host names.
- Prevalence (how many hosts reach the same destination) reported with every
  result; `--max-prevalence` to skip widely used destinations, off by default.
- Output: text, JSON, CSV (formula-safe); `--fail-on` exit code for automation.
- `beaconspot synth`: synthetic conn.log with a ground truth, documentation
  addresses only.
- `scripts/benchmark.py`: detection and speed on 300 hosts / 24 h.

### Found by measuring before release

- A short browsing burst scored 0.80: the persistence component was added.
- Microsecond timestamp noise turned into a Bowley skew of up to ±1 on a fixed
  period (found by a Hypothesis property test): skew is now 0 when the middle
  half of the gaps is narrower than 1 % of the median.
