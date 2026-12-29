"""Regression tests for sealedlog 0.1.1 review fixes."""

from __future__ import annotations

import hmac
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from sealedlog import Log, LogError
from sealedlog.chain import GENESIS, Record, canonical, seal_record, verify_records
from sealedlog.cli import main


def run_cli(argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    real = sys.stdin
    sys.stdin = io.StringIO(stdin)
    try:
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
    finally:
        sys.stdin = real
    return code, out.getvalue(), err.getvalue()


class TestSealedLogReviewFixes(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "audit.jsonl")

    def tearDown(self):
        self.dir.cleanup()

    def test_append_uses_lf_newline_only(self):
        log = Log(self.path)
        log.append({"msg": "first"})
        log.append({"msg": "second"})
        with open(self.path, "rb") as f:
            raw = f.read()
        self.assertNotIn(b"\r\n", raw)
        self.assertEqual(raw.count(b"\n"), 2)

    def test_tail_cache_invalidated_by_external_writer(self):
        log_a = Log(self.path)
        log_b = Log(self.path)
        log_a.append({"from": "a0"})
        log_b.append({"from": "b1"})
        # log_a must notice log_b's append instead of reusing its stale _tail_cache.
        rec = log_a.append({"from": "a2"})
        self.assertEqual(rec.seq, 2)
        self.assertTrue(Log(self.path).verify().ok)

    def test_tail_cache_invalidated_by_truncation(self):
        log = Log(self.path)
        log.append({"n": 0})
        log.append({"n": 1})
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            f.write("")
        rec = log.append({"n": "fresh"})
        self.assertEqual(rec.seq, 0)
        self.assertEqual(rec.prev, GENESIS)
        self.assertTrue(log.verify().ok)

    def test_allow_nan_false_in_log_append_and_canonical(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    canonical({"v": bad})
                with self.assertRaises(LogError):
                    Log(self.path).append({"v": bad})

    def test_records_catches_unicode_decode_error(self):
        with open(self.path, "wb") as f:
            f.write(b"\xff\xfe\x80\n")
        with self.assertRaises(LogError):
            list(Log(self.path).records())

    def test_verify_records_rejects_bool_seq(self):
        seal = seal_record(0, "t0", GENESIS, {"x": 1})
        rec = Record(seq=False, ts="t0", prev=GENESIS, seal=seal, entry={"x": 1})
        v = verify_records([rec])
        self.assertFalse(v.ok)
        self.assertIn("type", v.reason)

    def test_log_rejects_bool_seq_in_tail(self):
        seal = seal_record(0, "t0", GENESIS, {"x": 1})
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps({"seq": False, "ts": "t0", "prev": GENESIS, "seal": seal, "entry": {"x": 1}}) + "\n")
        with self.assertRaises(LogError):
            Log(self.path).head()

    def test_verify_records_uses_compare_digest_and_handles_non_ascii_seal(self):
        seal = seal_record(0, "t0", GENESIS, {"x": 1})
        rec = Record(seq=0, ts="t0", prev=GENESIS, seal=seal, entry={"x": 1})
        with mock.patch("sealedlog.chain.hmac.compare_digest", wraps=hmac.compare_digest) as spy:
            self.assertTrue(verify_records([rec]).ok)
            self.assertTrue(spy.called)

        bad_rec = Record(seq=0, ts="t0", prev=GENESIS, seal="bad-\u2603", entry={"x": 1})
        v = verify_records([bad_rec])
        self.assertFalse(v.ok)
        self.assertIn("tampered", v.reason)

    def test_cli_missing_key_file_exits_2(self):
        missing = os.path.join(self.dir.name, "no-such-key.bin")
        for args in (
            ["append", self.path, "--message", "hi", "--key-file", missing],
            ["verify", self.path, "--key-file", missing],
            ["head", self.path, "--key-file", missing],
        ):
            with self.subTest(args=args):
                code, _, err = run_cli(args)
                self.assertEqual(code, 2)
                self.assertTrue(err.strip())

    def test_cli_empty_and_whitespace_key_file_exits_2(self):
        for idx, content in enumerate((b"", b"   \n\t\r\n")):
            key_path = os.path.join(self.dir.name, f"empty-{idx}.key")
            with open(key_path, "wb") as f:
                f.write(content)
            for args in (
                ["append", self.path, "--message", "hi", "--key-file", key_path],
                ["verify", self.path, "--key-file", key_path],
                ["head", self.path, "--key-file", key_path],
            ):
                with self.subTest(content=content, args=args):
                    code, _, err = run_cli(args)
                    self.assertEqual(code, 2)
                    self.assertIn("empty", err)


if __name__ == "__main__":
    unittest.main()
