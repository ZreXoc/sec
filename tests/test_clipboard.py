"""Tests for exact `get` targets and clipboard backend selection."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from sec.clipboard import cmd_get


class ClipboardTests(unittest.TestCase):
    def test_ttl_without_a_reader_leaves_clipboard_unchanged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            clipboard = root / "clipboard"
            clipboard.write_text("previous value", encoding="utf-8")
            writer = root / "wl-copy"
            writer.write_text(
                "#!/bin/sh\n"
                'test -z "${SOPS_AGE_KEY+x}" || exit 1\n'
                'IFS= read -r value || :\n'
                'printf "%s" "$value" > "$CLIPBOARD_TEST_FILE"\n',
                encoding="utf-8",
            )
            writer.chmod(0o755)
            env = {
                "PATH": tmp,
                "WAYLAND_DISPLAY": "test-wayland",
                "CLIPBOARD_TEST_FILE": str(clipboard),
                "SOPS_AGE_KEY": "test-only-age-key",
            }
            data = ({"prod": {"TOKEN": "test value"}}, {"TOKEN": ("prod", "test value")}, {}, {})
            args = SimpleNamespace(target="TOKEN", clip=True, print=False, ttl=1)
            with patch.dict(os.environ, env), patch("sec.store.decrypt_all", return_value=data):
                with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as exc:
                    cmd_get(args)
                self.assertEqual(exc.exception.code, 1)
                self.assertIn("read-capable", stderr.getvalue())
                self.assertEqual(clipboard.read_text(encoding="utf-8"), "previous value")

                args.ttl = 0
                with redirect_stderr(io.StringIO()):
                    self.assertEqual(cmd_get(args), 0)
                self.assertEqual(clipboard.read_text(encoding="utf-8"), "test value")

    def test_get_resolves_only_one_exact_key(self) -> None:
        groups = {"prod": {"all": "literal key", "TOKEN": "linked key"}}
        flat = {key: ("prod", value) for key, value in groups["prod"].items()}
        data = (groups, flat, {}, {"alias": ["prod"]})
        args = SimpleNamespace(clip=False, print=True, ttl=0)
        with patch("sec.store.decrypt_all", return_value=data):
            for target, value in (("all", "literal key"), ("alias.TOKEN", "linked key")):
                with self.subTest(target=target), redirect_stdout(io.StringIO()) as stdout:
                    args.target = target
                    with patch.object(stdout, "isatty", return_value=True):
                        self.assertEqual(cmd_get(args), 0)
                    self.assertEqual(stdout.getvalue(), value + "\n")

            for target in ("prod", "alias", "alias.TOKEN,prod.all", " alias.TOKEN "):
                with self.subTest(target=target), redirect_stdout(io.StringIO()) as stdout:
                    args.target = target
                    with patch.object(stdout, "isatty", return_value=True), redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit) as exc:
                            cmd_get(args)
                    self.assertEqual(exc.exception.code, 1)
                    self.assertEqual(stdout.getvalue(), "")
