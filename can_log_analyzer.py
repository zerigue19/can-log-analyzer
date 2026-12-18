#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
can-log-analyzer — تحليل سجلات CAN (candump / CSV)

المطور / Developer: Zeraig Amine
الترخيص / License: MIT

أداة سطر أوامر بمكتبة Python القياسية فقط. تقرأ الملف بالبث (سطراً بسطر)
ولا تحمّله كاملاً في الذاكرة، وتحسب إحصاءات لكل معرّف CAN، مع تصفية
وتصدير JSON/CSV وتقرير نصي عربي.

Supported input formats
-----------------------
1) candump compact : (1234567890.123456) can0 123#DEADBEEF
                     (1234567890.123456) can0 18DAF110#1122334455667788
                     can0 123#R            (remote request / RTR)
                     can0 123##1DEADBEEF00 (CAN FD, flags nibble after ##)
2) candump bracket : can0 123 [8] DE AD BE EF 00 11 22 33
                     (1234567890.123456) can0 123 [4] DE AD BE EF
                     can0 123 [0] remote request
   Error frames in Linux style (identifier with CAN_ERR_FLAG 0x20000000),
   e.g. ``can0 20000080 [8] 00 00 00 00 00 00 00 00``, are counted as
   error frames. Lines containing ERROR / ERRORFRAME are also accepted.
3) Simple CSV      : timestamp,channel,id,data
                     1234567890.123456,can0,123,DEADBEEF
                   or timestamp,id,data   (channel omitted)
                   An optional header row is recognised; recognised column
                   names: timestamp/time/ts, channel/interface/bus,
                   id/can_id/identifier, data/payload/bytes.
                   ``id`` is hexadecimal (optional 0x prefix). ``data`` is
                   hexadecimal, contiguous (DEADBEEF) or space separated
                   (DE AD BE EF); empty data means a zero-length frame.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

__version__ = "1.0.0"
__author__ = "Zeraig Amine"

# ---------------------------------------------------------------------------
# حدود افتراضية معقولة / Default safety limits
# ---------------------------------------------------------------------------
DEFAULT_MAX_LINES = 2_000_000
DEFAULT_MAX_FILE_SIZE_MB = 512
DEFAULT_MAX_MALFORMED_EXAMPLES = 10
DEFAULT_MAX_MATCHES = 10_000
MAX_LINE_LENGTH = 8192
MAX_CLASSIC_DATA = 8
MAX_FD_DATA = 64
CAN_ERR_FLAG = 0x20000000
CAN_MAX_ID = 0x1FFFFFFF  # 29-bit extended identifier
CAN_MAX_STANDARD_ID = 0x7FF

_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
_TIMESTAMP_RE = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$")
_BRACKET_RE = re.compile(r"^\[(\d{1,3})\]$")

_CSV_COLUMN_ALIASES = {
    "timestamp": "timestamp", "time": "timestamp", "ts": "timestamp",
    "channel": "channel", "interface": "channel", "bus": "channel",
    "id": "id", "can_id": "id", "identifier": "id", "canid": "id",
    "data": "data", "payload": "data", "bytes": "data",
}


class ParseError(ValueError):
    """سطر لا يمكن تحليله / A line that cannot be parsed."""


class LimitExceeded(RuntimeError):
    """تم تجاوز حد الحجم أو عدد الأسطر / A configured limit was exceeded."""


@dataclass(frozen=True)
class Frame:
    """إطار CAN واحد / One decoded CAN frame."""

    timestamp: Optional[float]
    channel: str
    can_id: int
    data: bytes
    is_extended: bool = False
    is_error: bool = False
    is_rtr: bool = False
    is_fd: bool = False
    line_number: int = 0

    @property
    def id_hex(self) -> str:
        width = 8 if (self.is_extended or self.is_error) else 3
        return "0x" + format(self.can_id, "0{}X".format(width))

    def to_candump(self) -> str:
        """تمثيل candump مضغوط / Compact candump representation."""
        if self.is_rtr:
            payload = "R{}".format(len(self.data)) if self.data else "R"
            body = "{}#{}".format(format(self.can_id, "X"), payload)
        elif self.is_fd:
            body = "{}##0{}".format(
                format(self.can_id, "X"), self.data.hex().upper())
        else:
            body = "{}#{}".format(
                format(self.can_id, "X"), self.data.hex().upper())
        if self.timestamp is not None:
            return "({:.6f}) {} {}".format(self.timestamp, self.channel, body)
        return "{} {}".format(self.channel, body)


# ---------------------------------------------------------------------------
# أدوات تحقق صغيرة / Small validation helpers
# ---------------------------------------------------------------------------

def _parse_timestamp(text: str) -> float:
    text = text.strip()
    if not _TIMESTAMP_RE.match(text):
        raise ParseError("طابع زمني غير صالح / invalid timestamp: {!r}".format(text))
    value = float(text)
    if not math.isfinite(value) or value < 0:
        raise ParseError("طابع زمني خارج النطاق / timestamp out of range: {!r}".format(text))
    return value


def _parse_can_id(text: str) -> Tuple[int, bool, bool]:
    """يعيد (id, is_extended, is_error)."""
    cleaned = text.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or not _HEX_RE.match(cleaned):
        raise ParseError("معرّف CAN غير صالح / invalid CAN id: {!r}".format(text))
    value = int(cleaned, 16)
    is_error = bool(value & CAN_ERR_FLAG)
    if is_error:
        # Linux error frame: flag bit + error class in the low bits.
        if value & ~0x200001FF:
            raise ParseError("معرّف إطار خطأ غير صالح / invalid error-frame id: {!r}".format(text))
        return value, False, True
    if value > CAN_MAX_ID:
        raise ParseError("معرّف CAN أكبر من 29 بت / CAN id exceeds 29 bits: {!r}".format(text))
    return value, value > CAN_MAX_STANDARD_ID, False


def _parse_hex_data(text: str, max_len: int = MAX_FD_DATA) -> bytes:
    cleaned = text.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    cleaned = re.sub(r"[\s:_-]+", "", cleaned)
    if cleaned == "":
        return b""
    if len(cleaned) % 2 != 0 or not _HEX_RE.match(cleaned):
        raise ParseError("بيانات hex غير صالحة / invalid hex data: {!r}".format(text))
    data = bytes.fromhex(cleaned)
    if len(data) > max_len:
        raise ParseError(
            "بيانات أطول من {} بايت / data longer than {} bytes".format(max_len, max_len))
    return data


# ---------------------------------------------------------------------------
# محلّل الأسطر / Line parser (stateful only for an optional CSV header)
# ---------------------------------------------------------------------------

class LogParser:
    """يحلّل سطراً واحداً في كل مرة / Parses one line at a time.

    ``input_format`` is one of ``auto``, ``candump`` or ``csv``.
    ``parse_line`` returns a :class:`Frame`, or ``None`` for blank lines,
    comment lines and a CSV header row. It raises :class:`ParseError`
    for malformed lines.
    """

    def __init__(self, input_format: str = "auto") -> None:
        if input_format not in ("auto", "candump", "csv"):
            raise ValueError("صيغة إدخال غير معروفة / unknown input format: {}".format(input_format))
        self.input_format = input_format
        self._csv_columns: Optional[List[Optional[str]]] = None

    # -- public ---------------------------------------------------------
    def parse_line(self, line: str, line_number: int = 0) -> Optional[Frame]:
        stripped = line.strip()
        if not stripped:
            return None
        if stripped.startswith("#") or stripped.startswith("//"):
            return None
        if len(line) > MAX_LINE_LENGTH:
            raise ParseError(
                "سطر أطول من {} حرف / line longer than {} characters".format(
                    MAX_LINE_LENGTH, MAX_LINE_LENGTH))
        if self.input_format == "csv":
            return self._parse_csv(stripped, line_number)
        if self.input_format == "candump":
            return self._parse_candump(stripped, line_number)
        # auto: a comma (and no '#') means CSV; a known CSV header too.
        if "," in stripped and "#" not in stripped:
            return self._parse_csv(stripped, line_number)
        return self._parse_candump(stripped, line_number)

    # -- candump --------------------------------------------------------
    def _parse_candump(self, text: str, line_number: int) -> Frame:
        timestamp: Optional[float] = None
        rest = text
        if rest.startswith("("):
            closing = rest.find(")")
            if closing < 0:
                raise ParseError("قوس طابع زمني غير مغلق / unclosed timestamp parenthesis")
            timestamp = _parse_timestamp(rest[1:closing])
            rest = rest[closing + 1:].strip()
            if not rest:
                raise ParseError("سطر بلا إطار بعد الطابع الزمني / no frame after timestamp")
        tokens = rest.split()
        # Bare leading timestamp: 1234567890.123456 can0 123#DEAD
        if (timestamp is None and len(tokens) >= 3
                and _TIMESTAMP_RE.match(tokens[0]) and "." in tokens[0]
                and ("#" in tokens[2] or _BRACKET_RE.match(tokens[2])
                     or tokens[1].lower() not in ("rx", "tx"))):
            # Only treat it as a timestamp when what follows is not itself
            # a compact frame (a bare id cannot contain a dot, so this is
            # unambiguous in practice).
            if "#" not in tokens[0] and not _BRACKET_RE.match(tokens[1]):
                timestamp = _parse_timestamp(tokens[0])
                tokens = tokens[1:]
        if not tokens:
            raise ParseError("سطر فارغ / empty line")

        upper_tokens = [t.upper() for t in tokens]
        if any(t in ("ERROR", "ERRORFRAME", "ERROR_FRAME") for t in upper_tokens):
            return self._parse_error_text(tokens, timestamp, line_number)

        # Optional direction marker: can0 RX 123 [8] ...
        if len(tokens) >= 3 and tokens[1].lower() in ("rx", "tx"):
            tokens = [tokens[0]] + tokens[2:]

        # Compact form: [channel] id#data / id##flags+data / id#R
        compact_index = None
        for idx, token in enumerate(tokens):
            if "#" in token:
                compact_index = idx
                break
        if compact_index is not None:
            if compact_index > 1 or len(tokens) != compact_index + 1:
                raise ParseError("صيغة candump مضغوطة غير صالحة / invalid compact candump line")
            channel = tokens[0] if compact_index == 1 else "-"
            return self._parse_compact(tokens[compact_index], channel,
                                       timestamp, line_number)

        # Bracket form: [channel] id [len] byte byte ...
        bracket_index = None
        declared_len = None
        for idx, token in enumerate(tokens):
            match = _BRACKET_RE.match(token)
            if match:
                bracket_index = idx
                declared_len = int(match.group(1))
                break
        if bracket_index is None or declared_len is None:
            raise ParseError("صيغة candump غير معروفة / unrecognised candump line")
        if bracket_index == 1:
            channel, id_text = "-", tokens[0]
        elif bracket_index == 2:
            channel, id_text = tokens[0], tokens[1]
        else:
            raise ParseError("صيغة candump ذات أقواس غير صالحة / invalid bracket candump line")
        if declared_len > MAX_FD_DATA:
            raise ParseError("طول بيانات معلن أكبر من 64 / declared length exceeds 64")
        can_id, is_extended, is_error = _parse_can_id(id_text)
        tail = tokens[bracket_index + 1:]
        if tail and " ".join(tail).lower().startswith("remote"):
            return Frame(timestamp, channel, can_id, bytes(declared_len),
                         is_extended, is_error, True, False, line_number)
        if not tail:
            if declared_len != 0:
                raise ParseError("بيانات مفقودة رغم طول معلن / missing data bytes")
            data = b""
        else:
            data = _parse_hex_data(" ".join(tail), MAX_FD_DATA)
        if len(data) != declared_len:
            raise ParseError(
                "عدد البايتات {} لا يطابق الطول المعلن {} / byte count {} != declared length {}".format(
                    len(data), declared_len, len(data), declared_len))
        return Frame(timestamp, channel, can_id, data, is_extended,
                     is_error, False, declared_len > MAX_CLASSIC_DATA, line_number)

    def _parse_compact(self, token: str, channel: str,
                       timestamp: Optional[float], line_number: int) -> Frame:
        id_text, _, payload = token.partition("#")
        can_id, is_extended, is_error = _parse_can_id(id_text)
        if payload.startswith("#"):
            # CAN FD: id##<flags nibble><data>
            fd_payload = payload[1:]
            if not fd_payload or not _HEX_RE.match(fd_payload[0]):
                raise ParseError("إطار CAN FD بلا راية صالحة / CAN FD frame without a valid flags nibble")
            data = _parse_hex_data(fd_payload[1:], MAX_FD_DATA)
            return Frame(timestamp, channel, can_id, data, is_extended,
                         is_error, False, True, line_number)
        if payload[:1] in ("R", "r"):
            dlc_text = payload[1:]
            if dlc_text == "":
                dlc = 0
            elif dlc_text.isdigit() and int(dlc_text) <= MAX_CLASSIC_DATA:
                dlc = int(dlc_text)
            else:
                raise ParseError("طلب بعيد RTR غير صالح / invalid RTR frame")
            return Frame(timestamp, channel, can_id, bytes(dlc), is_extended,
                         is_error, True, False, line_number)
        data = _parse_hex_data(payload, MAX_CLASSIC_DATA)
        return Frame(timestamp, channel, can_id, data, is_extended,
                     is_error, False, False, line_number)

    def _parse_error_text(self, tokens: List[str], timestamp: Optional[float],
                          line_number: int) -> Frame:
        channel = "-"
        can_id = CAN_ERR_FLAG
        data = b""
        for token in tokens:
            if "#" in token:
                frame = self._parse_compact(token, channel, timestamp, line_number)
                return Frame(timestamp, frame.channel if frame.channel != "-" else channel,
                             frame.can_id, frame.data, frame.is_extended,
                             True, frame.is_rtr, frame.is_fd, line_number)
            if token.upper() not in ("ERROR", "ERRORFRAME", "ERROR_FRAME") and channel == "-":
                channel = token
        return Frame(timestamp, channel, can_id, data, False, True,
                     False, False, line_number)

    # -- CSV ------------------------------------------------------------
    def _parse_csv(self, text: str, line_number: int) -> Optional[Frame]:
        try:
            row = next(csv.reader(io.StringIO(text)))
        except (csv.Error, StopIteration) as exc:
            raise ParseError("سطر CSV غير صالح / invalid CSV line: {}".format(exc))
        fields = [f.strip() for f in row]
        lowered = [f.lower() for f in fields]
        if any(name in _CSV_COLUMN_ALIASES for name in lowered) and \
                all(name in _CSV_COLUMN_ALIASES for name in lowered):
            columns = [_CSV_COLUMN_ALIASES[name] for name in lowered]
            if "id" not in columns or "data" not in columns:
                raise ParseError("ترويسة CSV بلا عمودي id/data / CSV header lacks id/data columns")
            self._csv_columns = columns  # type: ignore[assignment]
            return None

        values: Dict[str, str] = {}
        if self._csv_columns is not None:
            if len(fields) != len(self._csv_columns):
                raise ParseError(
                    "عدد أعمدة CSV {} لا يطابق الترويسة {} / CSV column count mismatch".format(
                        len(fields), len(self._csv_columns)))
            for name, value in zip(self._csv_columns, fields):
                if name is not None:
                    values[name] = value
        elif len(fields) == 4:
            values = dict(zip(("timestamp", "channel", "id", "data"), fields))
        elif len(fields) == 3:
            values = dict(zip(("timestamp", "id", "data"), fields))
        else:
            raise ParseError(
                "يُتوقع 3 أو 4 أعمدة CSV، وُجد {} / expected 3 or 4 CSV columns, got {}".format(
                    len(fields), len(fields)))

        timestamp = None
        if values.get("timestamp"):
            timestamp = _parse_timestamp(values["timestamp"])
        channel = values.get("channel") or "-"
        can_id, is_extended, is_error = _parse_can_id(values.get("id", ""))
        data = _parse_hex_data(values.get("data", ""), MAX_FD_DATA)
        return Frame(timestamp, channel, can_id, data, is_extended,
                     is_error, False, len(data) > MAX_CLASSIC_DATA, line_number)


# ---------------------------------------------------------------------------
# الإحصاء / Statistics
# ---------------------------------------------------------------------------

@dataclass
class IdStats:
    channel: str
    can_id: int
    is_extended: bool = False
    is_error: bool = False
    count: int = 0
    first_timestamp: Optional[float] = None
    last_timestamp: Optional[float] = None
    _prev_timestamp: Optional[float] = None
    period_count: int = 0
    period_sum: float = 0.0
    period_min: Optional[float] = None
    period_max: Optional[float] = None
    out_of_order: int = 0
    data_lengths: Counter = field(default_factory=Counter)
    rtr_count: int = 0
    fd_count: int = 0

    def add(self, frame: Frame) -> None:
        self.count += 1
        self.data_lengths[len(frame.data)] += 1
        if frame.is_rtr:
            self.rtr_count += 1
        if frame.is_fd:
            self.fd_count += 1
        if frame.timestamp is not None:
            if self.first_timestamp is None or frame.timestamp < self.first_timestamp:
                self.first_timestamp = frame.timestamp
            if self.last_timestamp is None or frame.timestamp > self.last_timestamp:
                self.last_timestamp = frame.timestamp
            if self._prev_timestamp is not None:
                period = frame.timestamp - self._prev_timestamp
                if period < 0:
                    # Out-of-order timestamps are reported, not averaged in.
                    self.out_of_order += 1
                else:
                    self.period_count += 1
                    self.period_sum += period
                    if self.period_min is None or period < self.period_min:
                        self.period_min = period
                    if self.period_max is None or period > self.period_max:
                        self.period_max = period
            self._prev_timestamp = frame.timestamp

    @property
    def period_mean(self) -> Optional[float]:
        if self.period_count == 0:
            return None
        return self.period_sum / self.period_count

    def to_dict(self) -> Dict[str, object]:
        width = 8 if (self.is_extended or self.is_error) else 3
        return {
            "channel": self.channel,
            "id": self.can_id,
            "id_hex": "0x" + format(self.can_id, "0{}X".format(width)),
            "extended": self.is_extended,
            "error": self.is_error,
            "count": self.count,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "period_mean_s": self.period_mean,
            "period_min_s": self.period_min,
            "period_max_s": self.period_max,
            "period_samples": self.period_count,
            "out_of_order": self.out_of_order,
            "data_lengths": {str(k): self.data_lengths[k]
                             for k in sorted(self.data_lengths)},
            "rtr_count": self.rtr_count,
            "fd_count": self.fd_count,
        }


@dataclass
class AnalysisResult:
    total_lines: int = 0
    blank_or_comment_lines: int = 0
    parsed_frames: int = 0          # frames before filtering
    matched_frames: int = 0         # frames after filtering (== analysed)
    malformed_count: int = 0
    malformed_examples: List[Dict[str, object]] = field(default_factory=list)
    error_frames: int = 0
    rtr_frames: int = 0
    fd_frames: int = 0
    extended_frames: int = 0
    first_timestamp: Optional[float] = None
    last_timestamp: Optional[float] = None
    per_id: Dict[Tuple[str, int, bool], IdStats] = field(default_factory=dict)
    matches: List[Frame] = field(default_factory=list)
    matches_truncated: bool = False

    @property
    def duration(self) -> Optional[float]:
        if self.first_timestamp is None or self.last_timestamp is None:
            return None
        return self.last_timestamp - self.first_timestamp

    @property
    def frame_rate(self) -> Optional[float]:
        duration = self.duration
        if duration is None or duration <= 0:
            return None
        return self.matched_frames / duration

    def sorted_stats(self) -> List[IdStats]:
        return [self.per_id[key] for key in sorted(self.per_id)]

    def to_dict(self) -> Dict[str, object]:
        return {
            "tool": "can-log-analyzer",
            "version": __version__,
            "developer": __author__,
            "total_lines": self.total_lines,
            "blank_or_comment_lines": self.blank_or_comment_lines,
            "parsed_frames": self.parsed_frames,
            "matched_frames": self.matched_frames,
            "malformed_count": self.malformed_count,
            "malformed_examples": self.malformed_examples,
            "error_frames": self.error_frames,
            "rtr_frames": self.rtr_frames,
            "fd_frames": self.fd_frames,
            "extended_frames": self.extended_frames,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "duration_s": self.duration,
            "frame_rate_fps": self.frame_rate,
            "per_id": [stats.to_dict() for stats in self.sorted_stats()],
            "matches_truncated": self.matches_truncated,
        }


# ---------------------------------------------------------------------------
# التصفية / Filtering
# ---------------------------------------------------------------------------

def parse_id_filter(values: Optional[Sequence[str]]) -> Optional[Set[int]]:
    """يحلّل قيم --id (قابلة للتكرار ومفصولة بفواصل) / Parse --id values."""
    if not values:
        return None
    ids: Set[int] = set()
    for value in values:
        for part in value.split(","):
            part = part.strip()
            if not part:
                continue
            can_id, _, _ = _parse_can_id(part)  # raises ParseError
            ids.add(can_id)
    if not ids:
        raise ParseError("قائمة --id فارغة / empty --id list")
    return ids


def normalise_data_pattern(pattern: Optional[str]) -> Optional[str]:
    if pattern is None:
        return None
    cleaned = re.sub(r"[\s:_-]+", "", pattern.strip())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or not _HEX_RE.match(cleaned):
        raise ParseError(
            "نمط بيانات hex غير صالح / invalid hex data pattern: {!r}".format(pattern))
    if len(cleaned) > MAX_FD_DATA * 2:
        raise ParseError("نمط بيانات أطول من 64 بايت / data pattern longer than 64 bytes")
    return cleaned.upper()


def frame_matches(frame: Frame, id_filter: Optional[Set[int]],
                  data_pattern: Optional[str]) -> bool:
    if id_filter is not None and frame.can_id not in id_filter:
        return False
    if data_pattern is not None:
        if data_pattern not in frame.data.hex().upper():
            return False
    return True


# ---------------------------------------------------------------------------
# التحليل بالبث / Streaming analysis
# ---------------------------------------------------------------------------

def analyze_lines(lines: Iterable[str], input_format: str = "auto",
                  id_filter: Optional[Set[int]] = None,
                  data_pattern: Optional[str] = None,
                  max_lines: int = DEFAULT_MAX_LINES,
                  max_malformed_examples: int = DEFAULT_MAX_MALFORMED_EXAMPLES,
                  collect_matches: bool = False,
                  max_matches: int = DEFAULT_MAX_MATCHES,
                  match_sink: Optional[Callable[[Frame], None]] = None
                  ) -> AnalysisResult:
    """يحلّل أسطراً متدفقة دون تخزينها / Analyse a stream of lines.

    Statistics describe the frames that pass the filter; line and
    malformed counts always describe the whole input.
    """
    if max_lines <= 0:
        raise ValueError("max_lines يجب أن يكون موجباً / max_lines must be positive")
    parser = LogParser(input_format)
    result = AnalysisResult()
    for line_number, line in enumerate(lines, start=1):
        if line_number > max_lines:
            raise LimitExceeded(
                "تجاوز حد الأسطر ({}) / line limit exceeded ({})".format(
                    max_lines, max_lines))
        result.total_lines = line_number
        try:
            frame = parser.parse_line(line, line_number)
        except ParseError as exc:
            result.malformed_count += 1
            if len(result.malformed_examples) < max_malformed_examples:
                result.malformed_examples.append({
                    "line": line_number,
                    "text": line.strip()[:200],
                    "error": str(exc),
                })
            continue
        if frame is None:
            result.blank_or_comment_lines += 1
            continue
        result.parsed_frames += 1
        if not frame_matches(frame, id_filter, data_pattern):
            continue
        result.matched_frames += 1
        if frame.is_error:
            result.error_frames += 1
        if frame.is_rtr:
            result.rtr_frames += 1
        if frame.is_fd:
            result.fd_frames += 1
        if frame.is_extended:
            result.extended_frames += 1
        if frame.timestamp is not None:
            if result.first_timestamp is None or frame.timestamp < result.first_timestamp:
                result.first_timestamp = frame.timestamp
            if result.last_timestamp is None or frame.timestamp > result.last_timestamp:
                result.last_timestamp = frame.timestamp
        key = (frame.channel, frame.can_id, frame.is_error)
        stats = result.per_id.get(key)
        if stats is None:
            stats = IdStats(channel=frame.channel, can_id=frame.can_id,
                            is_extended=frame.is_extended,
                            is_error=frame.is_error)
            result.per_id[key] = stats
        stats.add(frame)
        if match_sink is not None:
            match_sink(frame)
        if collect_matches:
            if len(result.matches) < max_matches:
                result.matches.append(frame)
            else:
                result.matches_truncated = True
    return result


def analyze_file(path: str, input_format: str = "auto",
                 id_filter: Optional[Set[int]] = None,
                 data_pattern: Optional[str] = None,
                 max_lines: int = DEFAULT_MAX_LINES,
                 max_file_size_mb: float = DEFAULT_MAX_FILE_SIZE_MB,
                 max_malformed_examples: int = DEFAULT_MAX_MALFORMED_EXAMPLES,
                 collect_matches: bool = False,
                 max_matches: int = DEFAULT_MAX_MATCHES,
                 match_sink: Optional[Callable[[Frame], None]] = None
                 ) -> AnalysisResult:
    """يحلّل ملفاً (أو ``-`` للإدخال القياسي) بالبث / Analyse a file or stdin."""
    if path == "-":
        return analyze_lines(sys.stdin, input_format, id_filter, data_pattern,
                             max_lines, max_malformed_examples,
                             collect_matches, max_matches, match_sink)
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError("الملف غير موجود / file not found: {}".format(path))
    size = file_path.stat().st_size
    limit_bytes = int(max_file_size_mb * 1024 * 1024)
    if size > limit_bytes:
        raise LimitExceeded(
            "حجم الملف {:.1f} MiB يتجاوز الحد {} MiB / file size {:.1f} MiB exceeds limit {} MiB".format(
                size / (1024 * 1024), max_file_size_mb,
                size / (1024 * 1024), max_file_size_mb))
    with file_path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        return analyze_lines(handle, input_format, id_filter, data_pattern,
                             max_lines, max_malformed_examples,
                             collect_matches, max_matches, match_sink)


# ---------------------------------------------------------------------------
# التقارير والتصدير / Reports and export
# ---------------------------------------------------------------------------

def _fmt_ts(value: Optional[float]) -> str:
    return "-" if value is None else "{:.6f}".format(value)


def _fmt_period(value: Optional[float]) -> str:
    return "-" if value is None else "{:.3f} ms".format(value * 1000.0)


def build_arabic_report(result: AnalysisResult, source: str = "") -> str:
    lines: List[str] = []
    lines.append("تقرير تحليل سجل CAN — can-log-analyzer {}".format(__version__))
    lines.append("المطور: {}".format(__author__))
    if source:
        lines.append("المصدر: {}".format(source))
    lines.append("=" * 60)
    lines.append("إجمالي الأسطر: {}".format(result.total_lines))
    lines.append("أسطر فارغة/تعليقات/ترويسة: {}".format(result.blank_or_comment_lines))
    lines.append("إطارات محللة (قبل التصفية): {}".format(result.parsed_frames))
    lines.append("إطارات مطابقة ومحللة إحصائياً: {}".format(result.matched_frames))
    lines.append("أسطر مشوهة/غير قابلة للتحليل: {}".format(result.malformed_count))
    lines.append("إطارات خطأ: {}".format(result.error_frames))
    lines.append("إطارات طلب بعيد RTR: {}".format(result.rtr_frames))
    lines.append("إطارات CAN FD: {}".format(result.fd_frames))
    lines.append("إطارات بمعرّف موسع (29 بت): {}".format(result.extended_frames))
    lines.append("أول طابع زمني: {}".format(_fmt_ts(result.first_timestamp)))
    lines.append("آخر طابع زمني: {}".format(_fmt_ts(result.last_timestamp)))
    duration = result.duration
    lines.append("المدة: {}".format(
        "-" if duration is None else "{:.6f} s".format(duration)))
    rate = result.frame_rate
    lines.append("معدل الإطارات: {}".format(
        "-" if rate is None else "{:.2f} إطار/ثانية".format(rate)))
    lines.append("")
    lines.append("إحصاء لكل معرّف:")
    if not result.per_id:
        lines.append("  (لا إطارات مطابقة)")
    for stats in result.sorted_stats():
        width = 8 if (stats.is_extended or stats.is_error) else 3
        id_hex = "0x" + format(stats.can_id, "0{}X".format(width))
        lengths = ", ".join("{}×{}".format(length, stats.data_lengths[length])
                            for length in sorted(stats.data_lengths))
        flags = []
        if stats.is_error:
            flags.append("خطأ")
        if stats.is_extended:
            flags.append("موسع")
        if stats.rtr_count:
            flags.append("RTR×{}".format(stats.rtr_count))
        if stats.fd_count:
            flags.append("FD×{}".format(stats.fd_count))
        lines.append(
            "  {} {}: العدد={} أول={} آخر={} الفترة(متوسط/أدنى/أقصى)={}/{}/{} "
            "أطوال البيانات=[{}]{}".format(
                stats.channel, id_hex, stats.count,
                _fmt_ts(stats.first_timestamp), _fmt_ts(stats.last_timestamp),
                _fmt_period(stats.period_mean), _fmt_period(stats.period_min),
                _fmt_period(stats.period_max), lengths,
                (" (" + ", ".join(flags) + ")") if flags else ""))
        if stats.out_of_order:
            lines.append("    طوابع زمنية خارج الترتيب: {}".format(stats.out_of_order))
    if result.malformed_examples:
        lines.append("")
        lines.append("أمثلة على الأسطر المشوهة (حتى {}):".format(
            len(result.malformed_examples)))
        for example in result.malformed_examples:
            lines.append("  سطر {}: {}".format(example["line"], example["text"]))
            lines.append("    السبب: {}".format(example["error"]))
    if result.matches_truncated:
        lines.append("")
        lines.append("تنبيه: قُصّت قائمة الإطارات المطابقة المعروضة عند الحد الأقصى.")
    return "\n".join(lines) + "\n"


def write_json(result: AnalysisResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(result.to_dict(), handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def write_csv(result: AnalysisResult, path: str) -> None:
    columns = ["channel", "id_hex", "id_decimal", "extended", "error",
               "count", "first_timestamp", "last_timestamp",
               "period_mean_s", "period_min_s", "period_max_s",
               "period_samples", "out_of_order", "data_lengths",
               "rtr_count", "fd_count"]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        for stats in result.sorted_stats():
            entry = stats.to_dict()
            lengths = ";".join("{}:{}".format(k, v)
                               for k, v in entry["data_lengths"].items())  # type: ignore[union-attr]
            writer.writerow([
                entry["channel"], entry["id_hex"], entry["id"],
                entry["extended"], entry["error"], entry["count"],
                entry["first_timestamp"], entry["last_timestamp"],
                entry["period_mean_s"], entry["period_min_s"],
                entry["period_max_s"], entry["period_samples"],
                entry["out_of_order"], lengths,
                entry["rtr_count"], entry["fd_count"],
            ])


# ---------------------------------------------------------------------------
# واجهة سطر الأوامر / CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="can-log-analyzer",
        description=(
            "تحليل سجلات CAN بصيغ candump وCSV: إحصاء لكل معرّف، فترات، "
            "أسطر مشوهة، إطارات خطأ، تصفية وتصدير.\n"
            "Analyse CAN logs (candump / CSV) with per-ID statistics, "
            "filtering and JSON/CSV export."),
        epilog="المطور / Developer: {} — MIT License".format(__author__),
    )
    parser.add_argument("input", help="ملف السجل، أو - للإدخال القياسي / log file, or - for stdin")
    parser.add_argument("--format", choices=("auto", "candump", "csv"),
                        default="auto",
                        help="صيغة الإدخال (افتراضي: auto) / input format")
    parser.add_argument("--id", action="append", dest="ids", metavar="HEX",
                        help="تصفية حسب معرّف hex، قابل للتكرار أو مفصول بفواصل "
                             "مثل --id 123,1ABC / filter by hex CAN id (repeatable)")
    parser.add_argument("--data-pattern", metavar="HEX",
                        help="تصفية حسب نمط hex جزئي داخل البيانات مثل DEAD / "
                             "filter by partial hex pattern in the data")
    parser.add_argument("--show-matches", action="store_true",
                        help="طباعة الإطارات المطابقة بعد التقرير / print matching frames")
    parser.add_argument("--matches-file", metavar="PATH",
                        help="كتابة الإطارات المطابقة إلى ملف بصيغة candump / "
                             "write matching frames to a file")
    parser.add_argument("--json", metavar="PATH", dest="json_path",
                        help="تصدير النتيجة JSON / export result as JSON")
    parser.add_argument("--csv", metavar="PATH", dest="csv_path",
                        help="تصدير إحصاء كل معرّف CSV / export per-ID statistics as CSV")
    parser.add_argument("--report", metavar="PATH", dest="report_path",
                        help="كتابة التقرير النصي العربي إلى ملف / write the Arabic text report to a file")
    parser.add_argument("--quiet", action="store_true",
                        help="عدم طباعة التقرير على الشاشة / do not print the report")
    parser.add_argument("--max-lines", type=int, default=DEFAULT_MAX_LINES,
                        help="الحد الأقصى للأسطر (افتراضي: {}) / maximum lines".format(DEFAULT_MAX_LINES))
    parser.add_argument("--max-file-size-mb", type=float,
                        default=DEFAULT_MAX_FILE_SIZE_MB,
                        help="الحد الأقصى لحجم الملف MiB (افتراضي: {}) / maximum file size".format(DEFAULT_MAX_FILE_SIZE_MB))
    parser.add_argument("--max-malformed-examples", type=int,
                        default=DEFAULT_MAX_MALFORMED_EXAMPLES,
                        help="أقصى أمثلة أسطر مشوهة محفوظة (افتراضي: {}) / malformed examples kept".format(DEFAULT_MAX_MALFORMED_EXAMPLES))
    parser.add_argument("--max-matches", type=int, default=DEFAULT_MAX_MATCHES,
                        help="أقصى إطارات مطابقة معروضة (افتراضي: {}) / matching frames kept for display".format(DEFAULT_MAX_MATCHES))
    parser.add_argument("--version", action="version",
                        version="can-log-analyzer {} — {}".format(__version__, __author__))
    return parser


def _same_path(a: str, b: str) -> bool:
    try:
        return os.path.abspath(a) == os.path.abspath(b)
    except OSError:
        return a == b


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        id_filter = parse_id_filter(args.ids)
        data_pattern = normalise_data_pattern(args.data_pattern)
    except ParseError as exc:
        print("خطأ: {}".format(exc), file=sys.stderr)
        return 2
    if args.max_lines <= 0 or args.max_file_size_mb <= 0 \
            or args.max_malformed_examples < 0 or args.max_matches < 0:
        print("خطأ: حدود الحجم/الأسطر يجب أن تكون موجبة / limits must be positive",
              file=sys.stderr)
        return 2
    outputs = [p for p in (args.json_path, args.csv_path, args.report_path,
                           args.matches_file) if p]
    if args.input != "-":
        for output in outputs:
            if _same_path(args.input, output):
                print("خطأ: ملف الإخراج هو ملف الإدخال نفسه / output path equals input path: {}".format(output),
                      file=sys.stderr)
                return 2

    matches_handle = None
    match_sink = None
    try:
        if args.matches_file:
            matches_handle = open(args.matches_file, "w", encoding="utf-8")

            def _sink(frame: Frame, _handle=matches_handle) -> None:
                _handle.write(frame.to_candump() + "\n")

            match_sink = _sink
        result = analyze_file(
            args.input, input_format=args.format, id_filter=id_filter,
            data_pattern=data_pattern, max_lines=args.max_lines,
            max_file_size_mb=args.max_file_size_mb,
            max_malformed_examples=args.max_malformed_examples,
            collect_matches=args.show_matches, max_matches=args.max_matches,
            match_sink=match_sink)
    except FileNotFoundError as exc:
        print("خطأ: {}".format(exc), file=sys.stderr)
        return 2
    except LimitExceeded as exc:
        print("خطأ: {}".format(exc), file=sys.stderr)
        return 2
    except OSError as exc:
        print("خطأ في القراءة/الكتابة: {}".format(exc), file=sys.stderr)
        return 2
    finally:
        if matches_handle is not None:
            matches_handle.close()

    report = build_arabic_report(result, source=args.input)
    try:
        if args.report_path:
            with open(args.report_path, "w", encoding="utf-8") as handle:
                handle.write(report)
        if args.json_path:
            write_json(result, args.json_path)
        if args.csv_path:
            write_csv(result, args.csv_path)
    except OSError as exc:
        print("خطأ في الكتابة: {}".format(exc), file=sys.stderr)
        return 2

    if not args.quiet:
        sys.stdout.write(report)
    if args.show_matches:
        print("الإطارات المطابقة ({}):".format(len(result.matches)))
        for frame in result.matches:
            print(frame.to_candump())
        if result.matches_truncated:
            print("... قُصّت القائمة عند {} إطاراً".format(args.max_matches))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
