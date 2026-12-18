# can-log-analyzer — CAN log analysis

**Developer: Zeraig Amine** · Version 1.0.0 · MIT License

A Python 3 command-line tool (standard library only, no dependencies, no
network) for analysing CAN logs: per-ID statistics, frame periods,
malformed-line and error-frame counts, filtering by ID or data pattern, and
JSON/CSV/text-report export. Files are streamed line by line, so they are
never loaded fully into memory.

## Requirements

- Python 3.8 or newer (tested on 3.12.3). No external packages.

## Input formats

### 1) candump

```text
(1700000000.000000) can0 123#DEADBEEF00112233
can0 123 [8] DE AD BE EF 00 11 22 33
(1700000000.250000) can0 18DAF110#0102030405060708
can0 123#R
can0 123##1AABBCCDDEEFF00112233445566778899
(1700000000.400000) can0 20000080 [8] 00 00 00 00 00 00 00 00
```

- The compact `id#data` form and the bracket form `id [len] byte byte ...`,
  with or without a parenthesised timestamp, and with an optional `RX`/`TX`
  direction marker.
- 29-bit extended IDs, remote requests (RTR: `123#R` or
  `[0] remote request`), and CAN FD frames (`id##<flags><data>`, up to
  64 bytes; classic frames up to 8 bytes).
- Linux-style error frames (an ID with the `CAN_ERR_FLAG = 0x20000000` bit
  set, e.g. `20000080`), plus lines containing `ERROR`/`ERRORFRAME`.
- Blank lines and comments starting with `#` or `//` are skipped and are not
  counted as malformed.

### 2) Simple CSV

```csv
timestamp,channel,id,data
1700000000.000000,can0,123,DEADBEEF00112233
1700000000.150000,can0,456,11 22 33 44
```

- Columns: `timestamp,channel,id,data` or `timestamp,id,data` (no channel).
- Optional header row; recognised names: `timestamp/time/ts`,
  `channel/interface/bus`, `id/can_id/identifier`, `data/payload/bytes`, in
  any order.
- `timestamp` is in seconds (a decimal number), `id` is hexadecimal (an
  optional `0x` prefix is allowed), `data` is hexadecimal, contiguous or
  space-separated, and empty data means a zero-length frame.
- The format is detected automatically (`--format auto`) and can be forced
  with `--format candump` or `--format csv`.

## Usage

```bash
# Analyse the sample file (text report on screen)
python3 can_log_analyzer.py examples/sample.log

# Filter by ID and data pattern, showing the matching frames
python3 can_log_analyzer.py examples/sample.csv --id 123 --data-pattern DEAD --show-matches

# Several IDs + export
python3 can_log_analyzer.py examples/sample.log --id 123,456 \
    --json result.json --csv stats.csv --report report.txt \
    --matches-file matches.log

# From standard input
cat examples/sample.log | python3 can_log_analyzer.py -
```

On Windows: `run.bat examples\sample.log --show-matches`
(it uses `py -3` if available, otherwise `python`, and passes all arguments
through).

### Main options

| Option | Description |
|---|---|
| `--format auto\|candump\|csv` | Input format (default `auto`) |
| `--id HEX` | Filter by hex ID; repeatable or comma-separated |
| `--data-pattern HEX` | Partial hex pattern inside the data (spaces allowed) |
| `--show-matches` | Print matching frames after the report |
| `--matches-file PATH` | Write matches to a file in candump format |
| `--json/--csv/--report PATH` | Export JSON / per-ID CSV / text report |
| `--quiet` | Suppress the on-screen report |
| `--max-lines N` | Line limit (default 2,000,000) |
| `--max-file-size-mb N` | File-size limit in MiB (default 512) |
| `--max-malformed-examples N` | Malformed-line examples kept (default 10) |
| `--max-matches N` | Maximum matching frames shown (default 10,000) |

The statistics describe the frames that pass the filter; the line and
malformed-line counts always describe the whole file. An output path equal
to the input path is refused so the input is never overwritten.

## Real example output

`python3 can_log_analyzer.py examples/sample.log`:

```text
CAN log analysis report — can-log-analyzer 1.0.0
Developer: Zeraig Amine
Source: examples/sample.log
============================================================
Total lines: 11
Blank/comment/header lines: 1
Parsed frames (before filtering): 9
Matched frames analysed: 9
Malformed/unparseable lines: 1
Error frames: 1
Remote request (RTR) frames: 1
CAN FD frames: 0
Extended-ID frames (29-bit): 1
First timestamp: 1700000000.000000
Last timestamp: 1700000000.500000
Duration: 0.500000 s
Frame rate: 18.00 frames/second

Per-ID statistics:
  can0 0x123: count=5 first=1700000000.000000 last=1700000000.500000 period(mean/min/max)=125.000 ms/100.000 ms/150.000 ms data lengths=[0×1, 8×4] (RTR×1)
  can0 0x456: count=2 first=1700000000.150000 last=1700000000.300000 period(mean/min/max)=150.000 ms/150.000 ms/150.000 ms data lengths=[4×2]
  can0 0x18DAF110: count=1 first=1700000000.250000 last=1700000000.250000 period(mean/min/max)=-/-/- data lengths=[8×1] (extended)
  can0 0x20000080: count=1 first=1700000000.400000 last=1700000000.400000 period(mean/min/max)=-/-/- data lengths=[8×1] (error)

Malformed line examples (up to 1):
  line 10: this line is malformed
    reason: unrecognised candump line
```

## What is computed

- Per (channel, ID): count, first/last timestamp, mean/min/max period
  between consecutive frames, data-length distribution, RTR and FD counts.
- Totals: lines, frames, duration, frame rate, error/RTR/FD/extended
  frames, and malformed lines with a bounded set of examples and reasons.
- Out-of-order timestamps are counted and reported, and are excluded from
  the period average.

## Limits and honest limitations

- No DBC signal decoding and no interpretation of manufacturer-specific
  data; the analysis is at frame level only.
- The original CAN FD flags nibble is not preserved when matching frames
  are written out (they are written as `##0`), and RTR data is represented
  as zero bytes of DLC length in the statistics.
- A line longer than 8192 characters counts as malformed; the encoding is
  UTF-8 with invalid characters replaced (so such lines usually end up
  malformed).
- Exceeding the size/line limit stops the analysis with a clear error
  message and exit code 2.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

32 tests with synthetic logs (candump, CSV, malformed lines, periods,
filtering, export, limits) — all passing at delivery.

## Layout

```text
can_log_analyzer.py        the whole tool (parser + statistics + CLI)
run.bat                    Windows launcher
examples/sample.log        candump sample
examples/sample.csv        CSV sample
tests/test_can_log_analyzer.py
README.md · LICENSE (MIT) · .gitignore
```

## License

MIT — Copyright (c) 2026 Zeraig Amine. See `LICENSE`.
