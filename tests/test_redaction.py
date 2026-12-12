"""Streaming redaction and subprocess output regression tests."""

from __future__ import annotations

import argparse
import os
import signal
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from helpers import SecTestCase
from sec import runner


class RedactionTests(unittest.TestCase):
    def drain(self, selected, chunks, output=None, write_limit=None):
        if output is None:
            output = bytearray()

        def write(_fd, data):
            accepted = data[:write_limit]
            output.extend(accepted)
            return len(accepted)

        redactor = runner.build_redactor(selected)
        with patch.object(runner.os, "read", side_effect=chunks), patch.object(runner.os, "write", write):
            runner.stream_redacted(Mock(), 1, *redactor)
        return bytes(output)

    def test_short_raw_url_and_base64_at_every_byte_split(self):
        selected = {"SLASH": "/", "UNICODE": "π", "SHORT": "abc", "LONG": "abcdef", "EMPTY": ""}
        original = "/ %2F Lw== π %CF%80 z4A= abc abcdef YWJj YWJjZGVm!".encode()
        expected = (
            b"[REDACTED:SLASH] [REDACTED:SLASH] [REDACTED:SLASH] "
            b"[REDACTED:UNICODE] [REDACTED:UNICODE] [REDACTED:UNICODE] "
            b"[REDACTED:SHORT] [REDACTED:LONG] [REDACTED:SHORT] [REDACTED:LONG]!"
        )
        for i in range(1, len(original)):
            with self.subTest(split=i):
                self.assertEqual(self.drain(selected, [original[:i], original[i:], b""]), expected)

    def test_flushes_safe_bytes_without_waiting_for_eof(self):
        selected = {"SHORT": "abc", "LONG": "abcde", "TOKEN": "value", "INNER": "TOKEN"}
        output = bytearray()

        def chunks():
            yield b"!!abc"
            self.assertEqual(output, b"!!")
            yield b"de"
            self.assertEqual(output, b"!![REDACTED:LONG]")
            yield b" | value"
            self.assertEqual(output, b"!![REDACTED:LONG] | [REDACTED:TOKEN]")
            yield b""

        self.drain(selected, chunks(), output)

    def test_replacement_is_not_rescanned(self):
        selected = {"TOKEN": "value", "INNER": "TOKEN"}
        self.assertEqual(self.drain(selected, [b"value", b"!", b""]), b"[REDACTED:TOKEN]!")

    def test_overlapping_prefix_mismatch_and_eof(self):
        selected = {"SHORT": "ab", "LONG": "abcd", "NEXT": "cx"}
        self.assertEqual(
            self.drain(selected, [b"abc", b"x+abc", b""]),
            b"[REDACTED:SHORT][REDACTED:NEXT]+[REDACTED:SHORT]c",
        )
        self.assertEqual(self.drain(selected, [b"abc", b"d", b""]), b"[REDACTED:LONG]")

    def test_retries_short_writes_with_and_without_matches(self):
        for selected, expected in (({"KEY": "value"}, b"![REDACTED:KEY]!"), ({}, b"!value!")):
            with self.subTest(selected=selected):
                self.assertEqual(self.drain(selected, [b"!va", b"lue!", b""], write_limit=2), expected)

    def test_stream_error_reported_even_if_child_succeeds(self):
        args = argparse.Namespace(
            targets="all", strict=False, cmd=["--", sys.executable, "-c", "print('output')"]
        )
        with open(os.devnull, "rb") as stdout, tempfile.TemporaryFile() as stderr:
            with patch.object(runner, "load_selected", return_value=({}, {})):
                with patch.object(sys, "stdout", stdout), patch.object(sys, "stderr", stderr):
                    rc = runner.cmd_run(args)
            stderr.seek(0)
            self.assertIn(b"sec: stdout redaction failed:", stderr.read())
        self.assertEqual(rc, 1)


class RunSignalTests(SecTestCase):
    def test_signal_exit_status(self):
        self.init_store()
        result = self.run_sec(
            "run", "all", "--", sys.executable, "-c",
            "import os, signal; os.kill(os.getpid(), signal.SIGTERM)",
            timeout=5,
        )
        self.assertEqual(result.returncode, 128 + signal.SIGTERM, result.stderr)
