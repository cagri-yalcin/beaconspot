<h1 align="center">📡 BeaconSpot</h1>

<p align="center">
  <b>Find command-and-control beaconing in Zeek conn.log, JSON or CSV flow logs.</b><br>
  Every score comes with the numbers behind it. Zero dependencies.
</p>

<p align="center">
  <a href="https://github.com/cagri-yalcin/beaconspot/actions/workflows/tests.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/beaconspot/tests.yml?branch=main&label=tests&logo=github"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none-success">
  <img alt="Input" src="https://img.shields.io/badge/input-Zeek%20%7C%20JSON%20%7C%20CSV-informational">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
</p>

<p align="center"><img src="docs/demo.png" alt="beaconspot output on a synthetic day: five implants ranked first with scores 0.91 to 1.00, each with its period, jitter and five component scores" width="860"></p>

---

An implant on a compromised host "checks in" with its server on a timer, often
for days. In a day of traffic those check-ins are a few hundred lines among
hundreds of thousands, and nothing about any single one of them looks wrong.
What gives them away is the rhythm: the same gap, again and again, with about
the same number of bytes each time. People browsing do the opposite.

BeaconSpot groups connections by **source → destination:port/protocol**,
measures that rhythm and ranks the pairs. It does not just say "suspicious":
each result shows its period, jitter and five component scores, and `--explain`
prints the numbers each component was computed from.

```bash
beaconspot scan conn.log                              # Zeek TSV, also .gz, JSON lines or CSV
beaconspot scan conn.*.log.gz --allowlist ok.txt -f json -o beacons.json
beaconspot scan flows.csv --explain --top 10
zcat conn.log.gz | beaconspot scan - --fail-on 0.9    # exit 1 if anything scores 0.9+
```

No logs at hand? `beaconspot synth -o conn.log --truth truth.json` writes a
synthetic day (60 hosts, 24 h, five hidden implants) and the answer key.

## How a pair is scored

Connections that start within one second of each other are one check-in
(`--merge-window`). Pairs with fewer than 12 check-ins are not scored
(`--min-connections`). Each component is between 0 and 1:

| Component | Weight | Formula | Why |
|---|---|---|---|
| regularity | 0.30 | 1 − MAD(gaps) ÷ median(gaps) | an implant's gaps cluster around its sleep time |
| coverage | 0.15 | gaps seen ÷ gaps a steady rhythm would give over the pair's span | bursts have a tiny median gap and long silences |
| persistence | 0.20 | pair's span ÷ min(half the capture, 12 h) | a burst can be regular for a minute; an implant keeps going |
| symmetry | 0.10 | 1 − \|Bowley skew of the gaps\| | jitter is usually symmetric; human gaps have a long tail |
| size | 0.25 | 1 − MAD(bytes sent) ÷ median(bytes sent) | a check-in sends about the same every time |

The score is the weighted mean. Medians and MAD are used instead of means and
standard deviations so one tasking upload or one missed check-in cannot move
the result much. When the input has no byte counts, size is left out and the
other weights are rescaled; `--explain` says so.

Scores ≥ 0.85 are marked **high**, 0.70–0.85 **medium**; below `--min-score`
(0.70) nothing is shown.

**Prevalence is context, not score.** Next to each result BeaconSpot prints how
many internal hosts reach the same destination. Sixty hosts polling one server
on the hour is usually a managed agent, but a worm also reaches many hosts, so
this never lowers a score. `--max-prevalence N` skips such destinations
**only when you ask for it**.

## Measured, not claimed

`python scripts/benchmark.py` builds a synthetic day with a ground truth and
scores it: 300 hosts, 24 h, 302,938 connections. The background is bursty
browsing to 600 destinations, a chat app polling about once a minute with a random delay, NTP every
1024 s and an hourly patch agent. Five implants are hidden in it:

| Implant | Rank | Score |
|---|---|---|
| 60 s, no jitter, fixed size | 1 | 1.000 |
| 5 min, ±20 % jitter | 2 | 0.956 |
| 1 h low-and-slow, only 24 check-ins | 3 | 0.948 |
| 45 s over DNS, only in office hours | 4 | 0.945 |
| 15 min, ±50 % jitter | 5 | 0.923 |

With [`examples/allowlist.txt`](examples/allowlist.txt) (NTP and the patch agent):
**5 reported at ≥ 0.85, all five implants, precision 1.00.** Analysis took
1.2 s (about 245,000 flows/s, one core).

The same run, said plainly:

- **Without the allowlist, precision is 0.01.** NTP and the patch agent are
  periodic by design and score up to 1.00 on every host. That is correct
  behaviour, not a bug, and it is why the allowlist exists. Expect to build one
  for your network.
- **At 0.70 precision is 0.05.** The chat app (best 0.729) lands in the medium
  band on most of its 200 hosts. Its polling is semi-regular; the score says so.
  `--max-prevalence 10` removes it here, with the caveat above.
- **The data is synthetic and so is the tuning.** The weights were checked
  against this generator, not against real captures. A real network will have
  periodic traffic this one does not.

Two bugs the measurements found before the first release, both covered by
tests now:

1. A 14-connection browsing burst, 5 s apart and over in a minute, scored 0.80.
   Nothing measured how long a pair stayed active; **persistence** was added.
2. A perfectly periodic beacon lost up to 0.10 depending on the clock.
   Microsecond noise in timestamps made the Bowley skew swing between −1 and
   +1. Found by a Hypothesis property test (scaling time must not change the
   score). Skew is now 0 when the middle half of the gaps is narrower than 1 %
   of the median.

## Input

| Format | Detected by | Fields used |
|---|---|---|
| Zeek conn.log (TSV) | `#separator` / `#fields` header; any separator | `ts`, `id.orig_h`, `id.resp_h`, `id.resp_p`, `proto`, `orig_bytes` |
| Zeek JSON lines | first line starts with `{` | the same keys; `ts` as epoch or ISO 8601 |
| CSV | anything else, with a header | `ts`/`timestamp`/`time`, `src`/`source`/`src_ip`, `dst`/`destination`/`host`, `dport`/`port`/`dst_port`, optional `proto` and `bytes`/`orig_bytes`/`bytes_out` |

Files ending in `.gz` are decompressed; `-` reads standard input. A line that
cannot be used is skipped and counted, and the first five are shown with their
line numbers. A file without the required columns is an error (exit 2).

For CSV from a proxy, `dst` can be a host name; allowlist entries can be host
names too.

## Allowlist

One entry per line, `#` starts a comment, or `--ignore` on the command line:

```text
:123                  # NTP: any destination on port 123
198.51.100.10:443     # one address and port
10.0.0.0/8            # a network, any port
[2001:db8::5]:443     # IPv6 with a port
updates.example.com   # a host name (CSV input)
```

An allowlisted destination is never scored, so keep entries narrow and say in
the comment why each one is there.

## Output

- `text` (default): ranked table, one line of component scores per result,
  `--explain` for the numbers, colour only on a terminal (`NO_COLOR` respected).
- `json`: summary (flows, pairs, time range, what was skipped and why), the
  weights, and every result with its components and their details.
- `csv`: one row per result with each component as a column. Cells that start
  with `=`, `+`, `-` or `@` are prefixed with `'` so a spreadsheet does not run
  them.

Exit codes: 0 done, 1 `--fail-on` threshold reached, 2 error.

## Limits

- **One window at a time.** Give it a day or a week of logs; a check-in every
  6 h needs at least 3 days to reach 12 connections.
- **Sleep and gaps.** A laptop that sleeps at night splits an implant into
  "active" stretches; coverage and persistence drop. It still ranked 4th here
  (office hours only), but a beacon that runs one hour a day would be missed.
- **Per destination address.** An implant that rotates between many servers
  (domain fronting, fast flux) spreads its rhythm over many pairs. Grouping by
  destination name needs DNS logs; not done yet.
- **Not a verdict.** A high score means "this talks on a timer". Look at the
  destination, the process on the host and the payload before you call it
  malicious.

## Development

```bash
pip install -e ".[dev]"
pytest --cov=beaconspot       # 83 tests, 99 % coverage, Hypothesis property tests
mypy && ruff check src tests scripts
python scripts/benchmark.py   # the numbers above
```

CI runs the tests on Linux and Windows (Python 3.10 and 3.13) and macOS, type
and lint checks, the benchmark (it fails if an implant drops below 0.85), and
[LeakHound](https://github.com/cagri-yalcin/leakhound) over the whole git
history.

The scoring idea follows the open approach of tools such as RITA (Active
Countermeasures): interval and size statistics per connection pair. The code,
weights, persistence component and tests here are this project's own.

Built with Claude (an AI assistant); every number above comes from running the
code in this repository.

## License

MIT
