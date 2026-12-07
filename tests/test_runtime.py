"""Tests for clipboard retrieval (`get`), redaction (`run`), `exec`, and `shell`."""

from __future__ import annotations

import base64
import os
import signal
import sys
import time
import unittest
import urllib.parse

from helpers import SecTestCase


class RuntimeTests(SecTestCase):
    def test_get_and_env_safety_guards(self) -> None:
        self.init_store()
        secret = "guard-secret-value-abc123"
        self.assertEqual(self.run_sec("set", "llm", "GUARD_KEY", stdin_text=secret + "\n").returncode, 0)

        # Bare `sec get KEY` must refuse and exit 2
        r_bare = self.run_sec("get", "GUARD_KEY")
        self.assertEqual(r_bare.returncode, 2)
        self.assertEqual(r_bare.stdout, "")
        self.assertNotIn(secret, r_bare.stderr)

        # `sec get --print KEY` when stdout is piped (non-TTY) must refuse and exit 2
        r_print = self.run_sec("get", "--print", "GUARD_KEY")
        self.assertEqual(r_print.returncode, 2)
        self.assertEqual(r_print.stdout, "")
        self.assertNotIn(secret, r_print.stderr)

        # `sec env` without DIRENV_IN_ENVRC=1 must refuse and exit 2
        r_env_blocked = self.run_sec("env", "llm")
        self.assertEqual(r_env_blocked.returncode, 2)
        self.assertEqual(r_env_blocked.stdout, "")
        self.assertNotIn(secret, r_env_blocked.stderr)

        # Inside direnv, `sec env` emits valid export lines
        r_env_ok = self.run_sec("env", "llm", extra_env={"DIRENV_IN_ENVRC": "1"})
        self.assertEqual(r_env_ok.returncode, 0, r_env_ok.stderr)
        self.assertEqual(r_env_ok.stdout.strip(), f"export GUARD_KEY={secret}")

    def test_run_scoping_scrubbing_exit_code_and_chunk_redaction(self) -> None:
        self.init_store()
        tok_a = "tokA/part+one=xyz987"
        tok_b = "tokB_other_group_secret_456"
        self.assertEqual(self.run_sec("set", "svc_a", "TOKEN_A", stdin_text=tok_a + "\n").returncode, 0)
        self.assertEqual(self.run_sec("set", "svc_b", "TOKEN_B", stdin_text=tok_b + "\n").returncode, 0)

        # Inherited TOKEN_B in parent environment must be scrubbed when running only `svc_a`
        script = (
            "import base64, os, sys, urllib.parse\n"
            "assert os.environ.get('TOKEN_A'), 'missing TOKEN_A'\n"
            "assert 'TOKEN_B' not in os.environ, 'TOKEN_B leaked from parent env'\n"
            "assert 'EXAMPLE_KEY' not in os.environ, 'EXAMPLE_KEY leaked'\n"
            "s = os.environ['TOKEN_A']\n"
            "pad = 'X' * 4088\n"
            "uq = urllib.parse.quote(s, safe='')\n"
            "b64 = base64.b64encode(s.encode()).decode()\n"
            "sys.stdout.write(pad + s + '|u=' + uq + '|b=' + b64 + '\\n')\n"
            "sys.stderr.write('err:' + pad + s + '|' + b64 + '\\n')\n"
            "sys.exit(42)\n"
        )
        res = self.run_sec(
            "run",
            "svc_a",
            "--",
            sys.executable,
            "-c",
            script,
            extra_env={"TOKEN_B": tok_b, "EXAMPLE_KEY": "replace-me"},
        )
        self.assertEqual(res.returncode, 42)

        for stream_name, text in (("stdout", res.stdout), ("stderr", res.stderr)):
            self.assertNotIn(tok_a, text, f"raw secret leaked on {stream_name}")
            self.assertNotIn(urllib.parse.quote(tok_a, safe=""), text, f"urlencoded leaked on {stream_name}")
            self.assertNotIn(base64.b64encode(tok_a.encode()).decode(), text, f"b64 leaked on {stream_name}")
            self.assertIn("[REDACTED:TOKEN_A]", text)

        self.assertEqual(res.stdout.count("[REDACTED:TOKEN_A]"), 3)
        self.assertEqual(res.stderr.count("[REDACTED:TOKEN_A]"), 2)

    def test_exec_injects_selected_and_scrubs_unselected(self) -> None:
        self.init_store()
        self.assertEqual(self.run_sec("set", "svc_a", "TOKEN_A", stdin_text="alpha-secret-111\n").returncode, 0)
        self.assertEqual(self.run_sec("set", "svc_b", "TOKEN_B", stdin_text="beta-secret-222\n").returncode, 0)

        res = self.run_sec(
            "exec",
            "svc_a",
            "--",
            sys.executable,
            "-c",
            "import os; print(os.environ.get('TOKEN_A') == 'alpha-secret-111', 'TOKEN_B' in os.environ)",
            extra_env={"TOKEN_B": "beta-secret-222"},
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "True False")

    def test_get_clip_does_not_hang_on_forked_daemon(self) -> None:
        self.init_store()
        secret = "clip-secret-value-xyz789"
        self.assertEqual(self.run_sec("set", "llm", "CLIP_KEY", stdin_text=secret + "\n").returncode, 0)

        mock_bin = self.root / "mock-bin"
        mock_bin.mkdir()
        args_file = self.root / "wl-args.txt"
        val_file = self.root / "wl-val.txt"
        pid_file = self.root / "wl-pid.txt"

        wl_copy = mock_bin / "wl-copy"
        wl_copy.write_text(
            "#!/usr/bin/env sh\n"
            f'printf "%s\\n" "$*" > "{args_file}"\n'
            f'cat > "{val_file}"\n'
            "sleep 30 &\n"
            f'echo $! > "{pid_file}"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(wl_copy, 0o755)

        try:
            res = self.run_sec(
                "get",
                "-c",
                "CLIP_KEY",
                extra_env={
                    "WAYLAND_DISPLAY": "test-wayland",
                    "PATH": f"{mock_bin}{os.pathsep}{self.base_env.get('PATH', '')}",
                },
                timeout=5,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout, "")
            self.assertNotIn(secret, res.stderr)
            self.assertIn("Copied CLIP_KEY to clipboard.", res.stderr)
            self.assertEqual(val_file.read_text(encoding="utf-8"), secret)
            self.assertIn("--sensitive", args_file.read_text(encoding="utf-8"))
        finally:
            if pid_file.exists():
                try:
                    pid = int(pid_file.read_text(encoding="utf-8").strip())
                    os.kill(pid, signal.SIGTERM)
                except (ValueError, ProcessLookupError, PermissionError):
                    pass

    def test_get_clip_ttl_clears_only_matching_clipboard(self) -> None:
        self.init_store()
        secret = "ttl-secret-value-xyz123"
        self.assertEqual(self.run_sec("set", "llm", "TTL_KEY", stdin_text=secret + "\n").returncode, 0)

        mock_bin = self.root / "mock-clip"
        mock_bin.mkdir()
        clip_file = self.root / "clipboard.txt"

        (mock_bin / "wl-copy").write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib, sys\n"
            f"clip = pathlib.Path({str(clip_file)!r})\n"
            "if '--clear' in sys.argv[1:]:\n"
            "    clip.unlink(missing_ok=True)\n"
            "    sys.exit(0)\n"
            "clip.write_bytes(sys.stdin.buffer.read())\n",
            encoding="utf-8",
        )
        (mock_bin / "wl-paste").write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib, sys\n"
            f"clip = pathlib.Path({str(clip_file)!r})\n"
            "if not clip.exists():\n"
            "    sys.exit(1)\n"
            "sys.stdout.buffer.write(clip.read_bytes())\n",
            encoding="utf-8",
        )
        os.chmod(mock_bin / "wl-copy", 0o755)
        os.chmod(mock_bin / "wl-paste", 0o755)

        clip_env = {
            "WAYLAND_DISPLAY": "test-wayland",
            "PATH": f"{mock_bin}{os.pathsep}{self.base_env.get('PATH', '')}",
        }

        # Case 1: unchanged clipboard gets cleared after TTL
        r1 = self.run_sec("get", "-c", "--ttl", "1", "TTL_KEY", extra_env=clip_env)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertIn("clears in 1s", r1.stderr)
        self.assertTrue(clip_file.exists())
        self.assertEqual(clip_file.read_text(encoding="utf-8"), secret)

        deadline = time.monotonic() + 4.0
        while clip_file.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertFalse(clip_file.exists(), "clipboard should be cleared after TTL")

        # Case 2: overwritten clipboard must NOT be cleared
        r2 = self.run_sec("get", "-c", "--ttl", "1", "TTL_KEY", extra_env=clip_env)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        clip_file.write_text("user-copied-something-else", encoding="utf-8")
        time.sleep(1.5)
        self.assertTrue(clip_file.exists())
        self.assertEqual(clip_file.read_text(encoding="utf-8"), "user-copied-something-else")

    def test_shell_spawns_scoped_subshell(self) -> None:
        self.init_store()
        tok_a = "subshell-secret-alpha-111"
        tok_b = "subshell-secret-beta-222"
        self.assertEqual(self.run_sec("set", "svc_a", "TOKEN_A", stdin_text=tok_a + "\n").returncode, 0)
        self.assertEqual(self.run_sec("set", "svc_b", "TOKEN_B", stdin_text=tok_b + "\n").returncode, 0)

        res = self.run_sec(
            "shell",
            "svc_a",
            stdin_text=(
                f'test "$TOKEN_A" = "{tok_a}" && '
                'test -z "${TOKEN_B:-}" && '
                'test "$SEC_SHELL" = "svc_a" && '
                'echo SUBSHELL_OK\n'
            ),
            extra_env={"SHELL": "/bin/sh", "TOKEN_B": tok_b},
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "SUBSHELL_OK")
        self.assertIn("Entering subshell with: TOKEN_A", res.stderr)
        self.assertNotIn(tok_a, res.stderr)
        self.assertNotIn(tok_b, res.stderr)


if __name__ == "__main__":
    unittest.main()
