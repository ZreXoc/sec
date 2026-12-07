"""Unit and integration tests for `sec` using isolated temporary stores."""

from __future__ import annotations

import base64
import json
import os
import pathlib
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SEC_BIN = REPO_ROOT / "bin" / "sec"


class SecCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmpdir.name)
        self.age_key_file = self.root / "sops" / "age" / "keys.txt"
        self.sec_file = self.root / "secrets" / "env.sops.yaml"
        self.sops_cfg = self.sec_file.parent / ".sops.yaml"

        self.base_env = os.environ.copy()
        self.base_env.pop("SOPS_AGE_KEY", None)
        self.base_env.pop("DIRENV_IN_ENVRC", None)
        self.base_env["SEC_FILE"] = str(self.sec_file)
        self.base_env["SOPS_AGE_KEY_FILE"] = str(self.age_key_file)
        self.base_env["XDG_CACHE_HOME"] = str(self.root / "cache")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def run_sec(
        self,
        *args: str,
        stdin_text: str | None = None,
        extra_env: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = self.base_env.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [str(SEC_BIN), *args],
            input=stdin_text,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def init_store(self) -> None:
        res = self.run_sec("init")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_init_creates_expected_files_permissions_and_is_idempotent(self) -> None:
        res = self.run_sec("init")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("age1", res.stdout)
        self.assertNotIn("AGE-SECRET-KEY-", res.stdout)

        self.assertTrue(self.age_key_file.exists())
        self.assertTrue(self.sops_cfg.exists())
        self.assertTrue(self.sec_file.exists())

        self.assertEqual(stat.S_IMODE(self.age_key_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.sops_cfg.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(self.sec_file.stat().st_mode), 0o600)

        chk = self.run_sec("check")
        self.assertEqual(chk.returncode, 0, chk.stderr)
        self.assertEqual(chk.stdout.strip(), "OK: 1 groups, 1 keys")

        # Add a custom key, then re-run `sec init` without --force: custom key must remain.
        r_set = self.run_sec("set", "llm", "CUSTOM_KEY", stdin_text="my-secret-12345\n")
        self.assertEqual(r_set.returncode, 0, r_set.stderr)

        res2 = self.run_sec("init")
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertIn("existing", res2.stdout)

        ls_res = self.run_sec("ls")
        self.assertEqual(ls_res.returncode, 0, ls_res.stderr)
        self.assertIn("CUSTOM_KEY", ls_res.stdout)

    def test_set_unset_and_check_consistency(self) -> None:
        self.init_store()

        r1 = self.run_sec("set", "ops", "API_ONE", stdin_text="val-one-secret-111\n")
        self.assertEqual(r1.returncode, 0, r1.stderr)
        r2 = self.run_sec("set", "ops", "API_TWO", stdin_text="val-two-secret-222\n")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        r3 = self.run_sec("set", "solo", "SOLO_KEY", stdin_text="val-solo-secret-333\n")
        self.assertEqual(r3.returncode, 0, r3.stderr)

        chk = self.run_sec("check")
        self.assertEqual(chk.returncode, 0, chk.stderr)
        self.assertEqual(chk.stdout.strip(), "OK: 3 groups, 4 keys")

        # Remove one key from a multi-key group
        u1 = self.run_sec("unset", "ops", "API_ONE")
        self.assertEqual(u1.returncode, 0, u1.stderr)
        self.assertIn("Removed ops.API_ONE", u1.stdout)

        # Remove the only key in `solo` group (also removes empty group)
        u2 = self.run_sec("rm", "solo", "SOLO_KEY")
        self.assertEqual(u2.returncode, 0, u2.stderr)

        chk2 = self.run_sec("check")
        self.assertEqual(chk2.returncode, 0, chk2.stderr)
        self.assertEqual(chk2.stdout.strip(), "OK: 2 groups, 2 keys")

    def test_ls_variants_never_expose_secrets_or_enc_comments(self) -> None:
        self.init_store()
        secret = "super-secret-value-987654"
        self.assertEqual(self.run_sec("set", "llm", "MY_TOKEN", stdin_text=secret + "\n").returncode, 0)

        r_all = self.run_sec("ls")
        self.assertEqual(r_all.returncode, 0, r_all.stderr)
        self.assertIn("[default]", r_all.stdout)
        self.assertIn("[llm]", r_all.stdout)
        self.assertIn("MY_TOKEN", r_all.stdout)
        self.assertIn("Replace or remove this placeholder", r_all.stdout)
        self.assertNotIn(secret, r_all.stdout)
        self.assertNotIn("replace-me", r_all.stdout)
        self.assertNotIn("ENC[", r_all.stdout)

        r_grp = self.run_sec("ls", "llm")
        self.assertEqual(r_grp.returncode, 0, r_grp.stderr)
        self.assertIn("[llm]", r_grp.stdout)
        self.assertNotIn("[default]", r_grp.stdout)

        r_json = self.run_sec("ls", "--json")
        self.assertEqual(r_json.returncode, 0, r_json.stderr)
        data = json.loads(r_json.stdout)
        self.assertIn("llm", data["groups"])
        self.assertEqual(data["groups"]["llm"][0]["key"], "MY_TOKEN")
        self.assertNotIn(secret, r_json.stdout)

        r_nodec = self.run_sec("ls", "--no-decrypt")
        self.assertEqual(r_nodec.returncode, 0, r_nodec.stderr)
        self.assertIn("EXAMPLE_KEY", r_nodec.stdout)
        self.assertIn("MY_TOKEN", r_nodec.stdout)
        self.assertNotIn("ENC[", r_nodec.stdout)
        self.assertNotIn(secret, r_nodec.stdout)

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
            "python3",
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
            "python3",
            "-c",
            "import os; print(os.environ.get('TOKEN_A') == 'alpha-secret-111', 'TOKEN_B' in os.environ)",
            extra_env={"TOKEN_B": "beta-secret-222"},
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "True False")

    def test_check_fails_on_loose_permissions(self) -> None:
        self.init_store()
        os.chmod(self.sec_file, 0o644)
        res = self.run_sec("check")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("0600", res.stderr)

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

    def test_env_export_unset_and_shell_hook(self) -> None:
        self.init_store()
        tok_a = "hook-secret-alpha-123"
        tok_b = "hook-secret-beta-456"
        self.assertEqual(self.run_sec("set", "svc_a", "TOKEN_A", stdin_text=tok_a + "\n").returncode, 0)
        self.assertEqual(self.run_sec("set", "svc_b", "TOKEN_B", stdin_text=tok_b + "\n").returncode, 0)

        # Bare `sec env` remains blocked outside direnv; `sec use`/`sec clear` stubs exit 2
        self.assertEqual(self.run_sec("env", "svc_a").returncode, 2)
        self.assertEqual(self.run_sec("use", "svc_a").returncode, 2)
        self.assertEqual(self.run_sec("clear").returncode, 2)

        # `sec env --export` prints exports to stdout and key names only to stderr
        r_exp = self.run_sec("env", "--export", "svc_a")
        self.assertEqual(r_exp.returncode, 0, r_exp.stderr)
        self.assertEqual(r_exp.stdout.strip(), f"export TOKEN_A={tok_a}")
        self.assertIn("Exported to shell: TOKEN_A", r_exp.stderr)
        self.assertNotIn(tok_a, r_exp.stderr)

        # `sec env --unset` works without decryption
        r_unset = self.run_sec(
            "env",
            "--unset",
            "all",
            extra_env={
                "SOPS_AGE_KEY_FILE": str(self.root / "nonexistent-keys.txt"),
                "TOKEN_A": tok_a,
            },
        )
        self.assertEqual(r_unset.returncode, 0, r_unset.stderr)
        self.assertIn("unset EXAMPLE_KEY TOKEN_A TOKEN_B", r_unset.stdout)
        self.assertIn("Cleared from shell: TOKEN_A", r_unset.stderr)
        self.assertNotIn(tok_a, r_unset.stdout)
        self.assertNotIn(tok_a, r_unset.stderr)

        # Verify real shell hook round-trip in zsh (and bash if installed)
        env = self.base_env.copy()
        env["PATH"] = f"{SEC_BIN.parent}{os.pathsep}{env.get('PATH', '')}"
        for shell_name in ("zsh", "bash"):
            shell_path = shutil.which(shell_name)
            if not shell_path:
                continue
            script = (
                f'eval "$(command sec hook {shell_name})"\n'
                'sec use svc_a\n'
                f'test "${{TOKEN_A:-}}" = "{tok_a}"\n'
                'test -z "${TOKEN_B:-}"\n'
                'sec clear\n'
                'test -z "${TOKEN_A:-}"\n'
                'echo HOOK_OK\n'
            )
            proc = subprocess.run(
                [shell_path, "-c", script],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "HOOK_OK")
            self.assertNotIn(tok_a, proc.stderr)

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

    def test_shim_add_ls_rm_and_execution(self) -> None:
        self.init_store()
        tok_a = "shim-secret-alpha-111"
        tok_b = "shim-secret-beta-222"
        self.assertEqual(self.run_sec("set", "svc_a", "TOKEN_A", stdin_text=tok_a + "\n").returncode, 0)
        self.assertEqual(self.run_sec("set", "svc_b", "TOKEN_B", stdin_text=tok_b + "\n").returncode, 0)

        real_dir = self.root / "real-bin"
        shim_dir = self.root / "shim-bin"
        real_dir.mkdir()
        shim_dir.mkdir()

        real_tool = real_dir / "mytool"
        real_tool.write_text(
            "#!/usr/bin/env sh\n"
            'printf "A=%s B=%s ARGS=%s\\n" "${TOKEN_A:-}" "${TOKEN_B:-}" "$*"\n',
            encoding="utf-8",
        )
        os.chmod(real_tool, 0o755)

        unmanaged = shim_dir / "other"
        unmanaged.write_text("#!/usr/bin/env sh\necho unmanaged\n", encoding="utf-8")
        os.chmod(unmanaged, 0o755)

        add_res = self.run_sec("shim", "mytool", "svc_a", "--bin-dir", str(shim_dir))
        self.assertEqual(add_res.returncode, 0, add_res.stderr)
        self.assertIn("Installed shim:", add_res.stdout)

        shim_text = (shim_dir / "mytool").read_text(encoding="utf-8")
        self.assertEqual(len(shim_text.splitlines()), 3)
        self.assertIn("# sec-shim: svc_a", shim_text)

        ls_res = self.run_sec("shim", "--bin-dir", str(shim_dir))
        self.assertEqual(ls_res.returncode, 0, ls_res.stderr)
        self.assertIn("mytool", ls_res.stdout)
        self.assertIn("svc_a", ls_res.stdout)

        shim_env = self.base_env.copy()
        shim_env["TOKEN_B"] = tok_b
        shim_env["PATH"] = os.pathsep.join(
            [str(shim_dir), str(SEC_BIN.parent), str(real_dir), shim_env.get("PATH", "")]
        )
        run_tool = subprocess.run(
            [str(shim_dir / "mytool"), "--help", "-v"],
            env=shim_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(run_tool.returncode, 0, run_tool.stderr)
        self.assertEqual(run_tool.stdout.strip(), f"A={tok_a} B= ARGS=--help -v")

        # Graceful fallback when SEC_FILE is missing
        fallback_env = shim_env.copy()
        fallback_env["SEC_FILE"] = str(self.root / "missing.sops.yaml")
        run_fallback = subprocess.run(
            [str(shim_dir / "mytool"), "--plain"],
            env=fallback_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(run_fallback.returncode, 0, run_fallback.stderr)
        self.assertEqual(run_fallback.stdout.strip(), f"A= B={tok_b} ARGS=--plain")

        # Refuse to overwrite or remove unmanaged files without --force
        self.assertNotEqual(
            self.run_sec("shim", "other", "svc_a", "--bin-dir", str(shim_dir)).returncode,
            0,
        )
        self.assertNotEqual(
            self.run_sec("shim", "-d", "other", "--bin-dir", str(shim_dir)).returncode,
            0,
        )
        self.assertTrue(unmanaged.exists())

        rm_res = self.run_sec("shim", "-d", "mytool", "--bin-dir", str(shim_dir))
        self.assertEqual(rm_res.returncode, 0, rm_res.stderr)
        self.assertFalse((shim_dir / "mytool").exists())
        ls_empty = self.run_sec("shim", "--bin-dir", str(shim_dir))
        self.assertIn("No shims found", ls_empty.stdout)

    def test_import_from_dotenv_filters_dry_run_and_overwrite(self) -> None:
        self.init_store()
        self.assertEqual(self.run_sec("set", "other", "EXIST_OTHER", stdin_text="existing-other-val\n").returncode, 0)

        env_file = self.root / "source.env"
        env_file.write_text(
            "# comment line\n"
            'export KEY_ONE="val\\"one"\n'
            "KEY_TWO='literal$keep'\n"
            "KEY_DOLLAR=prefix$suffix\n"
            "EXIST_OTHER=conflict-val\n"
            "SKIP_ME=unused-val\n",
            encoding="utf-8",
        )

        dry = self.run_sec(
            "import",
            "imported",
            str(env_file),
            "--keys",
            "KEY_ONE,KEY_TWO,KEY_DOLLAR,EXIST_OTHER",
            "--dry-run",
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("would import 3 key(s)", dry.stdout)
        self.assertIn("KEY_DOLLAR contains '$'", dry.stderr)
        self.assertIn("Skipping EXIST_OTHER", dry.stderr)
        self.assertNotIn("prefix$suffix", dry.stderr)
        self.assertNotIn("imported", self.run_sec("ls").stdout)

        imp = self.run_sec(
            "import",
            "imported",
            str(env_file),
            "--keys",
            "KEY_ONE,KEY_TWO,KEY_DOLLAR,EXIST_OTHER",
        )
        self.assertEqual(imp.returncode, 0, imp.stderr)
        self.assertIn("Imported 3 key(s) into 'imported'", imp.stdout)
        self.assertEqual(self.run_sec("check").returncode, 0)

        verify_py = (
            "import os\n"
            "assert os.environ['KEY_ONE'] == 'val\"one'\n"
            "assert os.environ['KEY_TWO'] == 'literal$keep'\n"
            "assert os.environ['KEY_DOLLAR'] == 'prefix$suffix'\n"
            "assert 'SKIP_ME' not in os.environ\n"
            "print('IMPORT_VERIFIED')\n"
        )
        vr = self.run_sec("run", "imported", "--", "python3", "-c", verify_py)
        self.assertEqual(vr.returncode, 0, vr.stderr)
        self.assertEqual(vr.stdout.strip(), "IMPORT_VERIFIED")

        env_file.write_text('KEY_ONE="updated-one"\n', encoding="utf-8")
        no_ow = self.run_sec("import", "imported", str(env_file))
        self.assertEqual(no_ow.returncode, 0, no_ow.stderr)
        self.assertIn("Imported 0 key(s)", no_ow.stdout)
        self.assertIn("skipped 1 existing", no_ow.stdout)

        ow = self.run_sec("import", "imported", str(env_file), "--overwrite")
        self.assertEqual(ow.returncode, 0, ow.stderr)
        self.assertIn("Imported 1 key(s)", ow.stdout)
        vr2 = self.run_sec(
            "run",
            "imported.KEY_ONE",
            "--",
            "python3",
            "-c",
            "import os; assert os.environ['KEY_ONE'] == 'updated-one'; print('OVERWRITE_OK')",
        )
        self.assertEqual(vr2.returncode, 0, vr2.stderr)
        self.assertEqual(vr2.stdout.strip(), "OVERWRITE_OK")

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

    def test_hook_completions_load_cleanly_with_nounset(self) -> None:
        self.init_store()
        self.assertEqual(self.run_sec("set", "svc_a", "TOKEN_A", stdin_text="comp-secret-123\n").returncode, 0)

        env = self.base_env.copy()
        env["PATH"] = f"{SEC_BIN.parent}{os.pathsep}{env.get('PATH', '')}"

        z_hook = self.run_sec("hook", "zsh")
        self.assertIn("_sec()", z_hook.stdout)
        self.assertIn("compdef _sec sec", z_hook.stdout)

        b_hook = self.run_sec("hook", "bash")
        self.assertIn("_sec_complete()", b_hook.stdout)
        self.assertIn("complete -F _sec_complete sec", b_hook.stdout)

        for shell_name in ("zsh", "bash"):
            shell_path = shutil.which(shell_name)
            if not shell_path:
                continue
            proc = subprocess.run(
                [shell_path, "-u", "-c", f'eval "$(command sec hook {shell_name})"; sec use svc_a; test "$TOKEN_A" = "comp-secret-123"; sec clear; echo COMP_OK'],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "COMP_OK")

    def test_hook_wrap_functions_in_zsh_and_bash(self) -> None:
        self.init_store()
        tok_a = "wrap-secret-alpha-111"
        tok_b = "wrap-secret-beta-222"
        self.assertEqual(self.run_sec("set", "svc_a", "TOKEN_A", stdin_text=tok_a + "\n").returncode, 0)
        self.assertEqual(self.run_sec("set", "svc_b", "TOKEN_B", stdin_text=tok_b + "\n").returncode, 0)

        real_dir = self.root / "wrap-real"
        real_dir.mkdir()
        real_tool = real_dir / "mytool"
        real_tool.write_text(
            "#!/usr/bin/env sh\n"
            'printf "A=%s B=%s ARGS=%s\\n" "${TOKEN_A:-}" "${TOKEN_B:-}" "$*"\n',
            encoding="utf-8",
        )
        os.chmod(real_tool, 0o755)

        env = self.base_env.copy()
        env["TOKEN_B"] = tok_b
        env["PATH"] = os.pathsep.join([str(SEC_BIN.parent), str(real_dir), env.get("PATH", "")])

        for shell_name in ("zsh", "bash"):
            shell_path = shutil.which(shell_name)
            if not shell_path:
                continue
            script = (
                f'eval "$(command sec hook {shell_name} -w mytool:svc_a)"\n'
                'mytool --help -x\n'
            )
            proc = subprocess.run(
                [shell_path, "-u", "-c", script],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), f"A={tok_a} B= ARGS=--help -x")

    def test_hook_targets_completion_and_cli_fast_paths(self) -> None:
        self.init_store()
        secret_a = "comp-fastpath-secret-987"
        self.assertEqual(self.run_sec("set", "svc_a", "TOKEN_A", stdin_text=secret_a + "\n").returncode, 0)

        env = self.base_env.copy()
        env["PATH"] = f"{SEC_BIN.parent}{os.pathsep}{env.get('PATH', '')}"

        # Fast-path hook flags & argparse fallbacks
        hook_help = self.run_sec("hook", "--help")
        self.assertEqual(hook_help.returncode, 0)
        self.assertIn("--wrap", hook_help.stdout)

        hook_zsh_help = self.run_sec("hook", "zsh", "--help")
        self.assertEqual(hook_zsh_help.returncode, 0)
        self.assertIn("--wrap", hook_zsh_help.stdout)

        bad_shell = self.run_sec("hook", "fish")
        self.assertNotEqual(bad_shell.returncode, 0)
        self.assertIn("invalid choice", bad_shell.stderr)

        missing_wrap = self.run_sec("hook", "-w")
        self.assertNotEqual(missing_wrap.returncode, 0)

        flag_first = self.run_sec("hook", "-w", "mytool:svc_a", "zsh")
        self.assertEqual(flag_first.returncode, 0, flag_first.stderr)
        self.assertIn("mytool()", flag_first.stdout)

        eq_wrap = self.run_sec("hook", "--wrap=mytool:svc_a", "bash")
        self.assertEqual(eq_wrap.returncode, 0, eq_wrap.stderr)
        self.assertIn("mytool()", eq_wrap.stdout)

        exec_help = self.run_sec("exec", "--help")
        self.assertEqual(exec_help.returncode, 0)
        self.assertIn("targets", exec_help.stdout)

        exec_ok = self.run_sec(
            "exec",
            "svc_a",
            "--",
            sys.executable,
            "-c",
            "import os; print(os.environ.get('TOKEN_A', ''))",
        )
        self.assertEqual(exec_ok.returncode, 0, exec_ok.stderr)
        self.assertEqual(exec_ok.stdout.strip(), secret_a)

        # Quoted keys + sops trailer exclusion in awk completion helper
        quoted_file = self.root / "quoted.sops.yaml"
        quoted_file.write_text(
            "grp_q:\n"
            '  "DOUBLE_KEY": ENC[AES256_GCM,data:abc]\n'
            "  'SINGLE_KEY': ENC[AES256_GCM,data:def]\n"
            "sops:\n"
            "  lastmodified: '2026-01-01T00:00:00Z'\n",
            encoding="utf-8",
        )
        missing_file = self.root / "does-not-exist.sops.yaml"

        for shell_name in ("zsh", "bash"):
            shell_path = shutil.which(shell_name)
            if not shell_path:
                continue
            script = (
                f'eval "$(command sec hook {shell_name})"\n'
                '_sec_targets\n'
                'echo "---QUOTED---"\n'
                f'SEC_FILE="{quoted_file}" _sec_targets\n'
                'echo "---MISSING---"\n'
                f'SEC_FILE="{missing_file}" _sec_targets\n'
            )
            proc = subprocess.run(
                [shell_path, "-u", "-c", script],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            real_part, rest = proc.stdout.split("---QUOTED---\n", 1)
            quoted_part, missing_part = rest.split("---MISSING---\n", 1)

            real_lines = real_part.splitlines()
            self.assertIn("svc_a", real_lines)
            self.assertIn("TOKEN_A", real_lines)
            self.assertNotIn("sops", real_lines)
            self.assertNotIn("lastmodified", real_lines)
            self.assertNotIn(secret_a, proc.stdout)

            quoted_lines = quoted_part.splitlines()
            self.assertEqual(quoted_lines, ["grp_q", "DOUBLE_KEY", "SINGLE_KEY"])
            self.assertEqual(missing_part.strip(), "")

    def test_hook_self_caching_and_invalidation(self) -> None:
        sec_py_mtime = (REPO_ROOT / "sec.py").stat().st_mtime
        cache_dir = self.root / "cache" / "sec"
        cache_file = cache_dir / "hook-zsh.sh"

        first = self.run_sec("hook", "zsh")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("_sec()", first.stdout)
        self.assertTrue(cache_file.is_file())

        # Cache hit serves stored script without invoking Python
        cache_file.write_text("# cached-sentinel\n", encoding="utf-8")
        os.utime(cache_file, (sec_py_mtime + 10, sec_py_mtime + 10))
        hit = self.run_sec("hook", "zsh")
        self.assertEqual(hit.returncode, 0, hit.stderr)
        self.assertEqual(hit.stdout, "# cached-sentinel\n")

        # Stale cache older than sec.py invalidates and regenerates
        os.utime(cache_file, (sec_py_mtime - 10, sec_py_mtime - 10))
        refreshed = self.run_sec("hook", "zsh")
        self.assertEqual(refreshed.returncode, 0, refreshed.stderr)
        self.assertIn("_sec()", refreshed.stdout)
        self.assertNotIn("cached-sentinel", refreshed.stdout)

        # Wrap specs get distinct cache files
        wrap_foo = self.run_sec("hook", "zsh", "-w", "foo:svc_a")
        wrap_bar = self.run_sec("hook", "zsh", "-w", "bar:svc_a")
        self.assertEqual(wrap_foo.returncode, 0, wrap_foo.stderr)
        self.assertEqual(wrap_bar.returncode, 0, wrap_bar.stderr)
        self.assertIn("foo()", wrap_foo.stdout)
        self.assertNotIn("bar()", wrap_foo.stdout)
        self.assertIn("bar()", wrap_bar.stdout)
        self.assertNotIn("foo()", wrap_bar.stdout)
        wrap_caches = [p for p in cache_dir.glob("hook-*.sh") if p.name != "hook-zsh.sh"]
        self.assertEqual(len(wrap_caches), 2)

        # Invalid invocations are not cached and propagate error exit status
        bad = self.run_sec("hook", "fish")
        self.assertNotEqual(bad.returncode, 0)
        self.assertFalse((cache_dir / "hook-fish.sh").exists())

        # Unwritable cache directory falls back cleanly without error output
        ro_base = self.root / "ro_cache"
        ro_sec = ro_base / "sec"
        ro_sec.mkdir(parents=True)
        os.chmod(ro_sec, 0o500)
        try:
            ro_res = self.run_sec("hook", "zsh", extra_env={"XDG_CACHE_HOME": str(ro_base)})
            self.assertEqual(ro_res.returncode, 0, ro_res.stderr)
            self.assertEqual(ro_res.stderr, "")
            self.assertIn("_sec()", ro_res.stdout)
        finally:
            os.chmod(ro_sec, 0o700)

    def test_set_comment_add_update_preserve_and_clear(self) -> None:
        self.init_store()
        val_1 = "comment-secret-value-111"
        val_2 = "comment-secret-value-222"

        # 1. New key with -m attaches encrypted comment shown by sec ls / ls --json
        r1 = self.run_sec("set", "llm", "API_KEY", "-m", "Primary LLM key", stdin_text=val_1 + "\n")
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertIn("Saved llm.API_KEY", r1.stdout)

        ls_txt = self.run_sec("ls")
        self.assertEqual(ls_txt.returncode, 0, ls_txt.stderr)
        self.assertIn("API_KEY", ls_txt.stdout)
        self.assertIn("Primary LLM key", ls_txt.stdout)

        ls_json = self.run_sec("ls", "--json")
        self.assertEqual(ls_json.returncode, 0, ls_json.stderr)
        data = json.loads(ls_json.stdout)
        llm_entries = {item["key"]: item["description"] for item in data["groups"]["llm"]}
        self.assertEqual(llm_entries["API_KEY"], "Primary LLM key")

        ls_nodec = self.run_sec("ls", "--no-decrypt")
        self.assertEqual(ls_nodec.returncode, 0, ls_nodec.stderr)
        self.assertNotIn("ENC[", ls_nodec.stdout)

        chk = self.run_sec("check")
        self.assertEqual(chk.returncode, 0, chk.stderr)

        ex1 = self.run_sec("exec", "llm", "--", sys.executable, "-c", "import os; print(os.environ['API_KEY'])")
        self.assertEqual(ex1.returncode, 0, ex1.stderr)
        self.assertEqual(ex1.stdout.strip(), val_1)

        # 2. Rotate value without -m preserves existing comment
        r2 = self.run_sec("set", "llm", "API_KEY", stdin_text=val_2 + "\n")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        data2 = json.loads(self.run_sec("ls", "--json").stdout)
        self.assertEqual(data2["groups"]["llm"][0]["description"], "Primary LLM key")
        ex2 = self.run_sec("exec", "llm", "--", sys.executable, "-c", "import os; print(os.environ['API_KEY'])")
        self.assertEqual(ex2.stdout.strip(), val_2)

        # 3. Update comment only on existing key with empty stdin (and ignore caller SOPS_EDITOR)
        r3 = self.run_sec(
            "set",
            "llm",
            "API_KEY",
            "-m",
            "Rotated prod key",
            stdin_text="",
            extra_env={"SOPS_EDITOR": "false"},
        )
        self.assertEqual(r3.returncode, 0, r3.stderr)
        self.assertIn("Updated comment for llm.API_KEY", r3.stdout)
        ls3 = self.run_sec("ls")
        self.assertIn("Rotated prod key", ls3.stdout)
        self.assertNotIn("Primary LLM key", ls3.stdout)
        ex3 = self.run_sec("exec", "llm", "--", sys.executable, "-c", "import os; print(os.environ['API_KEY'])")
        self.assertEqual(ex3.stdout.strip(), val_2)

        # 4. Identical comment (sops exit code 200 no-op) exits 0 cleanly
        r4 = self.run_sec("set", "llm", "API_KEY", "-m", "Rotated prod key", stdin_text="")
        self.assertEqual(r4.returncode, 0, r4.stderr)

        # 5. Multi-line comment renders joined in sec ls and passes sec check
        r5 = self.run_sec("set", "llm", "API_KEY", "-m", "Line one\nLine two", stdin_text="")
        self.assertEqual(r5.returncode, 0, r5.stderr)
        ls5 = self.run_sec("ls")
        self.assertIn("Line one; Line two", ls5.stdout)
        self.assertEqual(self.run_sec("check").returncode, 0)

        # 6. Empty -m clears the comment cleanly
        r6 = self.run_sec("set", "llm", "API_KEY", "-m", "", stdin_text="")
        self.assertEqual(r6.returncode, 0, r6.stderr)
        self.assertIn("Cleared comment for llm.API_KEY", r6.stdout)
        data6 = json.loads(self.run_sec("ls", "--json").stdout)
        self.assertEqual(data6["groups"]["llm"][0]["description"], "")
        self.assertEqual(self.run_sec("check").returncode, 0)

        # 7. New key with -m and empty stdin still refuses empty value
        r7 = self.run_sec("set", "llm", "NEW_KEY", "-m", "note", stdin_text="")
        self.assertNotEqual(r7.returncode, 0)
        self.assertIn("empty value", r7.stderr)

        # 8. Sibling key comments stay untouched
        self.assertIn("Replace or remove this placeholder", self.run_sec("ls").stdout)

    def test_key_expiration_display_enforcement_and_lifecycle(self) -> None:
        self.init_store()
        short_val = "short-lived-secret-111"
        old_val = "expired-secret-value-222"

        # 1. New key with -e 12h and -m comment
        r1 = self.run_sec(
            "set",
            "temp",
            "SHORT_KEY",
            "-e",
            "12h",
            "-m",
            "Temp token",
            stdin_text=short_val + "\n",
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)

        ls_txt = self.run_sec("ls")
        self.assertEqual(ls_txt.returncode, 0, ls_txt.stderr)
        self.assertRegex(ls_txt.stdout, r"SHORT_KEY\s+\((?:11h59min|12h)\)\s+# Temp token")
        self.assertNotIn("[_sec_expires]", ls_txt.stdout)

        ls_json = self.run_sec("ls", "--json")
        self.assertEqual(ls_json.returncode, 0, ls_json.stderr)
        data = json.loads(ls_json.stdout)
        self.assertNotIn("_sec_expires", data["groups"])
        short_entry = data["groups"]["temp"][0]
        self.assertIn("expires_at", short_entry)
        self.assertIs(short_entry["expired"], False)
        default_entry = data["groups"]["default"][0]
        self.assertNotIn("expires_at", default_entry)

        chk1 = self.run_sec("check")
        self.assertEqual(chk1.returncode, 0, chk1.stderr)
        self.assertEqual(chk1.stdout.strip(), "OK: 2 groups, 2 keys")

        # 2. Already expired key stays retained in store, marked (expired), excluded from injection
        r2 = self.run_sec(
            "set",
            "temp",
            "OLD_KEY",
            "-e",
            "2020-01-01T00:00:00Z",
            stdin_text=old_val + "\n",
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)

        ls2 = self.run_sec("ls")
        self.assertEqual(ls2.returncode, 0, ls2.stderr)
        self.assertRegex(ls2.stdout, r"OLD_KEY\s+\(expired\)")
        self.assertNotIn(old_val, ls2.stdout)

        data2 = json.loads(self.run_sec("ls", "--json").stdout)
        temp_by_key = {item["key"]: item for item in data2["groups"]["temp"]}
        self.assertIs(temp_by_key["OLD_KEY"]["expired"], True)

        # Injection surfaces skip OLD_KEY, scrub inherited OLD_KEY from parent env, and inject SHORT_KEY
        check_py = (
            "import os; "
            f"assert os.environ.get('SHORT_KEY') == {short_val!r}; "
            "assert 'OLD_KEY' not in os.environ; "
            "print('SHORT=' + os.environ['SHORT_KEY']); "
            "print('OLD=' + os.environ.get('OLD_KEY', ''))"
        )
        run_res = self.run_sec(
            "run",
            "temp",
            "--",
            sys.executable,
            "-c",
            check_py,
            extra_env={"OLD_KEY": "stale-inherited"},
        )
        self.assertEqual(run_res.returncode, 0, run_res.stderr)
        self.assertEqual(run_res.stdout.splitlines(), ["SHORT=[REDACTED:SHORT_KEY]", "OLD="])
        self.assertIn("skipping expired key(s): OLD_KEY", run_res.stderr)

        exec_res = self.run_sec(
            "exec",
            "temp",
            "--",
            sys.executable,
            "-c",
            check_py,
            extra_env={"OLD_KEY": "stale-inherited"},
        )
        self.assertEqual(exec_res.returncode, 0, exec_res.stderr)
        self.assertEqual(exec_res.stdout.splitlines(), [f"SHORT={short_val}", "OLD="])
        self.assertIn("skipping expired key(s): OLD_KEY", exec_res.stderr)

        env_res = self.run_sec("env", "--export", "temp")
        self.assertEqual(env_res.returncode, 0, env_res.stderr)
        self.assertIn(f"export SHORT_KEY={short_val}", env_res.stdout)
        self.assertNotIn("OLD_KEY", env_res.stdout)
        self.assertIn("skipping expired key(s): OLD_KEY", env_res.stderr)

        unset_env = self.run_sec("env", "--unset", "temp")
        self.assertEqual(unset_env.returncode, 0, unset_env.stderr)
        self.assertIn("OLD_KEY", unset_env.stdout)

        shell_res = self.run_sec(
            "shell",
            "temp",
            stdin_text='printf "SHORT=%s OLD=%s\\n" "${SHORT_KEY:-}" "${OLD_KEY:-}"\n',
            extra_env={"SHELL": "/bin/sh", "OLD_KEY": "stale-inherited"},
        )
        self.assertEqual(shell_res.returncode, 0, shell_res.stderr)
        self.assertEqual(shell_res.stdout.strip(), f"SHORT={short_val} OLD=")
        self.assertIn("skipping expired key(s): OLD_KEY", shell_res.stderr)

        shim_dir = self.root / "exp-shim"
        real_dir = self.root / "exp-real"
        shim_dir.mkdir()
        real_dir.mkdir()
        real_tool = real_dir / "exptool"
        real_tool.write_text(
            "#!/usr/bin/env sh\n"
            'printf "SHORT=%s OLD=%s\\n" "${SHORT_KEY:-}" "${OLD_KEY:-}"\n',
            encoding="utf-8",
        )
        os.chmod(real_tool, 0o755)
        self.assertEqual(self.run_sec("shim", "exptool", "temp", "--bin-dir", str(shim_dir)).returncode, 0)
        shim_env = self.base_env.copy()
        shim_env["OLD_KEY"] = "stale-inherited"
        shim_env["PATH"] = os.pathsep.join([str(shim_dir), str(SEC_BIN.parent), str(real_dir), shim_env.get("PATH", "")])
        shim_proc = subprocess.run([str(shim_dir / "exptool")], env=shim_env, capture_output=True, text=True)
        self.assertEqual(shim_proc.returncode, 0, shim_proc.stderr)
        self.assertEqual(shim_proc.stdout.strip(), f"SHORT={short_val} OLD=")
        self.assertIn("skipping expired key(s): OLD_KEY", shim_proc.stderr)

        chk2 = self.run_sec("check")
        self.assertEqual(chk2.returncode, 0, chk2.stderr)
        self.assertEqual(chk2.stdout.strip(), "OK: 2 groups, 3 keys (1 expired)")

        # 3. Renew and clear expiry without changing stored value
        renew = self.run_sec("set", "temp", "OLD_KEY", "-e", "2d", stdin_text="")
        self.assertEqual(renew.returncode, 0, renew.stderr)
        self.assertRegex(self.run_sec("ls").stdout, r"OLD_KEY\s+\((?:1d23h|2d)\)")
        exec_renewed = self.run_sec("exec", "OLD_KEY", "--", sys.executable, "-c", "import os; print(os.environ['OLD_KEY'])")
        self.assertEqual(exec_renewed.returncode, 0, exec_renewed.stderr)
        self.assertEqual(exec_renewed.stdout.strip(), old_val)

        cleared = self.run_sec("set", "temp", "OLD_KEY", "-e", "never", stdin_text="")
        self.assertEqual(cleared.returncode, 0, cleared.stderr)
        self.assertIn("Cleared expiry", cleared.stdout)
        data3 = json.loads(self.run_sec("ls", "--json").stdout)
        temp3 = {item["key"]: item for item in data3["groups"]["temp"]}
        self.assertNotIn("expires_at", temp3["OLD_KEY"])

        # 4. Removing expiring key cleans up _sec_expires cleanly
        self.assertEqual(self.run_sec("unset", "temp", "SHORT_KEY").returncode, 0)
        chk3 = self.run_sec("check")
        self.assertEqual(chk3.returncode, 0, chk3.stderr)
        self.assertEqual(chk3.stdout.strip(), "OK: 2 groups, 2 keys")

        # 5. Validation guards & completion filtering
        self.assertNotEqual(self.run_sec("set", "temp", "BAD_KEY", "-e", "bogus", stdin_text="abc\n").returncode, 0)
        self.assertNotEqual(self.run_sec("set", "temp", "ZERO_KEY", "-e", "0m", stdin_text="abc\n").returncode, 0)
        self.assertNotEqual(self.run_sec("set", "_sec_expires", "FOO", stdin_text="abc\n").returncode, 0)

        for shell_name in ("zsh", "bash"):
            shell_path = shutil.which(shell_name)
            if not shell_path:
                continue
            comp_env = self.base_env.copy()
            comp_env["PATH"] = f"{SEC_BIN.parent}{os.pathsep}{comp_env.get('PATH', '')}"
            proc = subprocess.run(
                [shell_path, "-u", "-c", f'eval "$(command sec hook {shell_name})"; _sec_targets'],
                env=comp_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = proc.stdout.splitlines()
            self.assertNotIn("_sec_expires", lines)
            self.assertEqual(lines.count("OLD_KEY"), 1)


if __name__ == "__main__":
    unittest.main()
