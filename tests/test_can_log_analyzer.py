# -*- coding: utf-8 -*-
"""اختبارات can-log-analyzer بسجلات تركيبية / Synthetic-log unit tests.

المطور / Developer: Zeraig Amine
تشغيل / Run:  python -m unittest discover -s tests -v
"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import can_log_analyzer as cla  # noqa: E402


class TestCandumpParsing(unittest.TestCase):
    def setUp(self):
        self.parser = cla.LogParser("candump")

    def test_compact_with_timestamp(self):
        frame = self.parser.parse_line("(1234567890.123456) can0 123#DEADBEEF", 1)
        self.assertEqual(frame.timestamp, 1234567890.123456)
        self.assertEqual(frame.channel, "can0")
        self.assertEqual(frame.can_id, 0x123)
        self.assertEqual(frame.data, bytes.fromhex("DEADBEEF"))
        self.assertFalse(frame.is_extended)

    def test_bracket_without_timestamp(self):
        frame = self.parser.parse_line("can0 123 [8] DE AD BE EF 00 11 22 33", 1)
        self.assertIsNone(frame.timestamp)
        self.assertEqual(frame.can_id, 0x123)
        self.assertEqual(len(frame.data), 8)
        self.assertEqual(frame.data[:4], bytes.fromhex("DEADBEEF"))

    def test_bracket_with_timestamp_and_direction(self):
        frame = self.parser.parse_line("(1700000000.5) can1 RX 456 [2] AA BB", 1)
        self.assertEqual(frame.channel, "can1")
        self.assertEqual(frame.data, bytes.fromhex("AABB"))

    def test_extended_id(self):
        frame = self.parser.parse_line("(1.0) can0 18DAF110#01020304", 1)
        self.assertTrue(frame.is_extended)
        self.assertEqual(frame.id_hex, "0x18DAF110")

    def test_rtr_compact_and_bracket(self):
        compact = self.parser.parse_line("can0 123#R8", 1)
        self.assertTrue(compact.is_rtr)
        self.assertEqual(len(compact.data), 8)
        bracket = self.parser.parse_line("can0 123 [0] remote request", 2)
        self.assertTrue(bracket.is_rtr)

    def test_can_fd_compact(self):
        payload = "AA" * 16
        frame = self.parser.parse_line("can0 123##1" + payload, 1)
        self.assertTrue(frame.is_fd)
        self.assertEqual(len(frame.data), 16)

    def test_error_frame_flag(self):
        frame = self.parser.parse_line(
            "(1.0) can0 20000080 [8] 00 00 00 00 00 00 00 00", 1)
        self.assertTrue(frame.is_error)
        self.assertEqual(frame.can_id, 0x20000080)

    def test_error_frame_text(self):
        frame = self.parser.parse_line("(1.0) can0 ERRORFRAME", 1)
        self.assertTrue(frame.is_error)
        self.assertEqual(frame.channel, "can0")

    def test_blank_and_comment_skipped(self):
        self.assertIsNone(self.parser.parse_line("", 1))
        self.assertIsNone(self.parser.parse_line("# comment", 2))

    def test_malformed_lines_raise(self):
        bad_lines = [
            "hello world",
            "can0 123 [8] DE AD",            # byte count != declared length
            "can0 123#XYZ",                  # non-hex data
            "can0 123#DEA",                  # odd hex length
            "can0 1FFFFFFF0#DEAD",           # id wider than 29 bits
            "(not-a-time) can0 123#DEAD",    # bad timestamp
            "can0 123#" + "AA" * 9,          # classic frame longer than 8
        ]
        for line in bad_lines:
            with self.assertRaises(cla.ParseError, msg=line):
                self.parser.parse_line(line, 1)


class TestCsvParsing(unittest.TestCase):
    def test_csv_four_columns_with_header(self):
        parser = cla.LogParser("csv")
        self.assertIsNone(parser.parse_line("timestamp,channel,id,data", 1))
        frame = parser.parse_line("1700000000.25,can0,123,DEADBEEF", 2)
        self.assertEqual(frame.timestamp, 1700000000.25)
        self.assertEqual(frame.channel, "can0")
        self.assertEqual(frame.can_id, 0x123)
        self.assertEqual(frame.data, bytes.fromhex("DEADBEEF"))

    def test_csv_three_columns_and_space_data(self):
        parser = cla.LogParser("auto")
        frame = parser.parse_line("1700000000.5,0x456,11 22 33 44", 1)
        self.assertEqual(frame.channel, "-")
        self.assertEqual(frame.can_id, 0x456)
        self.assertEqual(frame.data, bytes.fromhex("11223344"))

    def test_csv_header_column_order(self):
        parser = cla.LogParser("csv")
        self.assertIsNone(parser.parse_line("id,data,timestamp,channel", 1))
        frame = parser.parse_line("123,DEAD,10.5,vcan0", 2)
        self.assertEqual(frame.channel, "vcan0")
        self.assertEqual(frame.timestamp, 10.5)

    def test_csv_empty_data(self):
        frame = cla.LogParser("csv").parse_line("10.0,can0,123,", 1)
        self.assertEqual(frame.data, b"")

    def test_csv_malformed(self):
        parser = cla.LogParser("csv")
        with self.assertRaises(cla.ParseError):
            parser.parse_line("10.0,can0,ZZZ,DEAD", 1)
        with self.assertRaises(cla.ParseError):
            parser.parse_line("10.0,can0", 2)


class TestAnalysis(unittest.TestCase):
    LINES = [
        "(100.000000) can0 123#DEADBEEF",
        "(100.100000) can0 123#DEADBEEF",
        "(100.300000) can0 123#01020304",
        "(100.350000) can0 456#11223344",
        "(100.400000) can0 20000080 [8] 00 00 00 00 00 00 00 00",
        "this is malformed",
        "",
        "# a comment",
        "(100.500000) can0 456#11223345",
    ]

    def test_totals_duration_and_rate(self):
        result = cla.analyze_lines(self.LINES)
        self.assertEqual(result.total_lines, 9)
        self.assertEqual(result.parsed_frames, 6)
        self.assertEqual(result.matched_frames, 6)
        self.assertEqual(result.malformed_count, 1)
        self.assertEqual(result.error_frames, 1)
        self.assertEqual(result.blank_or_comment_lines, 2)
        self.assertAlmostEqual(result.duration, 0.5)
        self.assertAlmostEqual(result.frame_rate, 12.0)

    def test_period_statistics(self):
        result = cla.analyze_lines(self.LINES)
        stats = result.per_id[("can0", 0x123, False)]
        self.assertEqual(stats.count, 3)
        self.assertAlmostEqual(stats.first_timestamp, 100.0)
        self.assertAlmostEqual(stats.last_timestamp, 100.3)
        self.assertAlmostEqual(stats.period_min, 0.1)
        self.assertAlmostEqual(stats.period_max, 0.2)
        self.assertAlmostEqual(stats.period_mean, 0.15)
        self.assertEqual(dict(stats.data_lengths), {4: 3})

    def test_malformed_examples_are_limited(self):
        lines = ["bad line {}".format(i) for i in range(25)]
        result = cla.analyze_lines(lines, max_malformed_examples=5)
        self.assertEqual(result.malformed_count, 25)
        self.assertEqual(len(result.malformed_examples), 5)
        self.assertEqual(result.malformed_examples[0]["line"], 1)

    def test_out_of_order_timestamps_not_averaged(self):
        lines = [
            "(100.0) can0 123#AA",
            "(99.0) can0 123#BB",
            "(101.0) can0 123#CC",
        ]
        stats = cla.analyze_lines(lines).per_id[("can0", 0x123, False)]
        self.assertEqual(stats.out_of_order, 1)
        self.assertEqual(stats.period_count, 1)
        self.assertAlmostEqual(stats.period_mean, 2.0)

    def test_filter_by_id_list(self):
        result = cla.analyze_lines(
            self.LINES, id_filter=cla.parse_id_filter(["123,456"]))
        self.assertEqual(result.parsed_frames, 6)
        self.assertEqual(result.matched_frames, 5)
        self.assertEqual(result.error_frames, 0)

    def test_filter_by_data_pattern(self):
        result = cla.analyze_lines(
            self.LINES, data_pattern=cla.normalise_data_pattern("dead beef"))
        self.assertEqual(result.matched_frames, 2)

    def test_filter_id_and_pattern_combined(self):
        result = cla.analyze_lines(
            self.LINES, id_filter={0x456},
            data_pattern=cla.normalise_data_pattern("45"))
        self.assertEqual(result.matched_frames, 1)

    def test_collect_matches_with_limit(self):
        result = cla.analyze_lines(
            self.LINES, collect_matches=True, max_matches=2)
        self.assertEqual(len(result.matches), 2)
        self.assertTrue(result.matches_truncated)

    def test_invalid_filter_values(self):
        with self.assertRaises(cla.ParseError):
            cla.parse_id_filter(["ZZZ"])
        with self.assertRaises(cla.ParseError):
            cla.normalise_data_pattern("XYZ!")

    def test_line_limit(self):
        with self.assertRaises(cla.LimitExceeded):
            cla.analyze_lines(self.LINES, max_lines=3)

    def test_no_timestamps(self):
        result = cla.analyze_lines(["can0 123 [2] AA BB",
                                    "can0 123 [2] AA BC"])
        self.assertIsNone(result.duration)
        self.assertIsNone(result.frame_rate)
        stats = result.per_id[("can0", 0x123, False)]
        self.assertIsNone(stats.period_mean)


class TestCliAndExport(unittest.TestCase):
    def _write_sample(self, directory):
        path = Path(directory) / "sample.log"
        path.write_text("\n".join(TestAnalysis.LINES) + "\n", encoding="utf-8")
        return path

    def test_cli_report_json_csv_and_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = self._write_sample(tmp)
            json_path = Path(tmp) / "result.json"
            csv_path = Path(tmp) / "stats.csv"
            report_path = Path(tmp) / "report.txt"
            matches_path = Path(tmp) / "matches.log"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = cla.main([
                    str(sample), "--id", "123", "--show-matches",
                    "--json", str(json_path), "--csv", str(csv_path),
                    "--report", str(report_path),
                    "--matches-file", str(matches_path)])
            self.assertEqual(code, 0)
            output = stdout.getvalue()
            self.assertIn("Zeraig Amine", output)
            self.assertIn("0x123", output)
            self.assertIn("can0 123#DEADBEEF", output)

            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["matched_frames"], 3)
            self.assertEqual(payload["malformed_count"], 1)
            self.assertEqual(payload["per_id"][0]["id_hex"], "0x123")

            csv_text = csv_path.read_text(encoding="utf-8")
            self.assertIn("channel,id_hex", csv_text)
            self.assertIn("0x123", csv_text)

            self.assertIn("تقرير تحليل سجل CAN",
                          report_path.read_text(encoding="utf-8"))
            match_lines = matches_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(match_lines), 3)

    def test_cli_csv_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.csv"
            sample.write_text(
                "timestamp,channel,id,data\n"
                "100.0,can0,123,DEAD\n"
                "100.1,can0,123,BEEF\n", encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = cla.main([str(sample)])
            self.assertEqual(code, 0)
            self.assertIn("إطارات مطابقة ومحللة إحصائياً: 2", stdout.getvalue())

    def test_cli_missing_file_returns_2(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = cla.main(["/nonexistent/definitely-missing.log"])
        self.assertEqual(code, 2)
        self.assertIn("خطأ", stderr.getvalue())

    def test_cli_refuses_output_over_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = self._write_sample(tmp)
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = cla.main([str(sample), "--json", str(sample)])
            self.assertEqual(code, 2)
            # Input must be untouched.
            self.assertIn("123#DEADBEEF", sample.read_text(encoding="utf-8"))

    def test_cli_invalid_pattern_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = self._write_sample(tmp)
            with redirect_stderr(io.StringIO()):
                code = cla.main([str(sample), "--data-pattern", "ZZ"])
            self.assertEqual(code, 2)

    def test_file_size_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = self._write_sample(tmp)
            with self.assertRaises(cla.LimitExceeded):
                cla.analyze_file(str(sample), max_file_size_mb=0.000001)


if __name__ == "__main__":
    unittest.main()
