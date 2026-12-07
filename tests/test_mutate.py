"""Tests for dotenv import, key comments (`-m`), and key expiration (`-e`)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import unittest

from helpers import SEC_BIN, SecTestCase


class MutateTests(SecTestCase):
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
        vr = self.run_sec("run", "imported", "--", sys.executable, "-c", verify_py)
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
            sys.executable,
            "-c",
            "import os; assert os.environ['KEY_ONE'] == 'updated-one'; print('OVERWRITE_OK')",
        )
        self.assertEqual(vr2.returncode, 0, vr2.stderr)
        self.assertEqual(vr2.stdout.strip(), "OVERWRITE_OK")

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
