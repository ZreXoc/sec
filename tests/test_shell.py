"""Tests for shell hooks, completions, shims, fast paths, and self-caching."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import unittest

from helpers import REPO_ROOT, SEC_BIN, SecTestCase


class ShellTests(SecTestCase):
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

    def test_hook_clears_deleted_exports_without_shadowing_shell_variables(self) -> None:
        self.init_store()
        values = {
            "_sec_sub": "test-subcommand",
            "_sec_out": "test-output\nexport DECOY=not-an-export",
            "_sec_tracked": "test-track",
        }
        for name, value in values.items():
            res = self.run_sec("set", "svc", name, stdin_text=value + "\n")
            self.assertEqual(res.returncode, 0, res.stderr)

        env = self.base_env.copy()
        env["PATH"] = f"{SEC_BIN.parent}{os.pathsep}{env.get('PATH', '')}"
        for shell_name in ("zsh", "bash"):
            shell_path = shutil.which(shell_name)
            if not shell_path:
                continue
            with self.subTest(shell=shell_name):
                shell_store = self.sec_file.with_name(f"{shell_name}.sops.yaml")
                shutil.copyfile(self.sec_file, shell_store)
                script = (
                    f'eval "$(command sec hook {shell_name})"\n'
                    'sec use svc\n'
                    'test "$_sec_sub" = test-subcommand\n'
                    "test \"$_sec_out\" = 'test-output\nexport DECOY=not-an-export'\n"
                    'test "$_sec_tracked" = test-track\n'
                    'sec clear _sec_sub\n'
                    'test -z "${_sec_sub+x}"\n'
                    'test "${_sec_out+x}" = x\n'
                    'export _sec_sub=manual DECOY=keep EXAMPLE_KEY=managed\n'
                    'command sec unset svc _sec_sub\n'
                    'command sec unset svc _sec_out\n'
                    'command sec unset svc _sec_tracked\n'
                    f'eval "$(command sec hook {shell_name})"\n'
                    'sec clear\n'
                    'test "$_sec_sub" = manual\n'
                    'test "$DECOY" = keep\n'
                    'test -z "${_sec_out+x}${_sec_tracked+x}${EXAMPLE_KEY+x}"\n'
                )
                proc = subprocess.run(
                    [shell_path, "-eu", "-c", script],
                    env=dict(env, SEC_FILE=str(shell_store)),
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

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
            'test -z "${SOPS_AGE_KEY+x}" || exit 98\n'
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

        duplicate_dir = self.root / "duplicate-bin"
        duplicate = self.run_sec("shim", "mytool", "svc_b", "--bin-dir", str(duplicate_dir))
        self.assertEqual(duplicate.returncode, 0, duplicate.stderr)
        alias_dir = self.root / "aliased-bin"
        alias_dir.mkdir()
        (alias_dir / "mytool").symlink_to(duplicate_dir / "mytool")

        shim_env = self.base_env.copy()
        shim_env["TOKEN_B"] = tok_b
        shim_env["PATH"] = os.pathsep.join(
            [
                str(shim_dir), str(shim_dir), str(alias_dir), str(duplicate_dir),
                str(SEC_BIN.parent), str(real_dir), shim_env.get("PATH", ""),
            ]
        )
        run_tool = subprocess.run(
            [str(shim_dir / "mytool"), "--help", "-v"],
            env=shim_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(run_tool.returncode, 0, run_tool.stderr)
        self.assertEqual(run_tool.stdout.strip(), f"A={tok_a} B= ARGS=--help -v")

        # Graceful fallback when SEC_FILE is missing
        fallback_env = shim_env.copy()
        fallback_env["SEC_FILE"] = str(self.root / "missing.sops.yaml")
        fallback_env["SOPS_AGE_KEY"] = "inline-test-value"
        run_fallback = subprocess.run(
            [str(shim_dir / "mytool"), "--plain"],
            env=fallback_env,
            capture_output=True,
            text=True,
            timeout=10,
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
            'test -z "${SOPS_AGE_KEY+x}" || exit 98\n'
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

            fallback = subprocess.run(
                [shell_path, "-eu", "-c", script + 'test "$SOPS_AGE_KEY" = inline-test-value\n'],
                env=dict(
                    env,
                    SEC_FILE=str(self.root / "missing.sops.yaml"),
                    SOPS_AGE_KEY="inline-test-value",
                ),
                capture_output=True,
                text=True,
            )
            self.assertEqual(fallback.returncode, 0, fallback.stderr)
            self.assertEqual(fallback.stdout.strip(), f"A= B={tok_b} ARGS=--help -x")

    def test_hook_completes_explain_command_and_targets(self) -> None:
        self.sec_file.parent.mkdir(parents=True)
        self.sec_file.write_text("svc:\n  TOKEN_A: ENC[value]\nsops:\n", encoding="utf-8")
        env = self.base_env.copy()
        env["PATH"] = f"{SEC_BIN.parent}{os.pathsep}{env.get('PATH', '')}"
        scripts = {
            "bash": (
                'COMP_WORDS=(sec exp); COMP_CWORD=1; _sec_complete\n'
                'printf "%s\\n" "${COMPREPLY[@]}"\n'
                'COMP_WORDS=(sec explain svc); COMP_CWORD=2; _sec_complete\n'
                'printf "%s\\n" "${COMPREPLY[@]}"\n'
            ),
            "zsh": (
                '_describe() { printf "%s\\n" "${subcmds[@]%%:*}"; }\n'
                'compadd() { printf "%s\\n" "${targets[@]}"; }\n'
                'words=(sec exp); CURRENT=2; _sec\n'
                'words=(sec explain svc); CURRENT=3; _sec\n'
            ),
        }
        for shell_name, script in scripts.items():
            shell_path = shutil.which(shell_name)
            if not shell_path:
                continue
            with self.subTest(shell=shell_name):
                proc = subprocess.run(
                    [shell_path, "-eu", "-c", f'eval "$(command sec hook {shell_name})"\n' + script],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("explain", proc.stdout.splitlines())
                self.assertIn("svc", proc.stdout.splitlines())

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
        newest_mtime = max(
            SEC_BIN.stat().st_mtime,
            (REPO_ROOT / "sec" / "shell.py").stat().st_mtime,
        )
        oldest_mtime = min(
            SEC_BIN.stat().st_mtime,
            (REPO_ROOT / "sec" / "shell.py").stat().st_mtime,
        )
        cache_dir = self.root / "cache" / "sec"
        cache_file = cache_dir / "hook-zsh.sh"

        first = self.run_sec("hook", "zsh")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("_sec()", first.stdout)
        self.assertTrue(cache_file.is_file())

        # Cache hit serves stored script without invoking Python
        cache_file.write_text("# cached-sentinel\n", encoding="utf-8")
        os.utime(cache_file, (newest_mtime + 10, newest_mtime + 10))
        hit = self.run_sec("hook", "zsh")
        self.assertEqual(hit.returncode, 0, hit.stderr)
        self.assertEqual(hit.stdout, "# cached-sentinel\n")

        # Stale cache older than sec sources invalidates and regenerates
        os.utime(cache_file, (oldest_mtime - 10, oldest_mtime - 10))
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

        # bin/sec dispatcher must never leak PYTHONPATH into child processes
        self.init_store()
        self.assertEqual(self.run_sec("set", "svc_a", "TOKEN_A", stdin_text="pp-check-123\n").returncode, 0)
        clean_env = self.base_env.copy()
        clean_env.pop("PYTHONPATH", None)
        pp_res = subprocess.run(
            [str(SEC_BIN), "exec", "svc_a", "--", sys.executable, "-c", "import os; print('PYTHONPATH' in os.environ)"],
            env=clean_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(pp_res.returncode, 0, pp_res.stderr)
        self.assertEqual(pp_res.stdout.strip(), "False")


if __name__ == "__main__":
    unittest.main()
