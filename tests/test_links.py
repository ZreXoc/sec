"""Tests for group/key linking (`sec link`), expansion, cycle detection, expiry, and pruning."""

from __future__ import annotations

import json
import os
import pty
import subprocess
import sys
import unittest

from helpers import SEC_BIN, SecTestCase


class LinkTests(SecTestCase):
    def test_link_create_list_ls_runtime_and_get(self) -> None:
        self.init_store()
        search_val = "search-secret-token-111"
        app_other_val = "app-unrelated-secret-222"
        openai_val = "openai-llm-secret-333"
        extra_val = "extra-bare-secret-444"

        self.assertEqual(self.run_sec("link").stdout.strip(), "(no links configured)")

        self.assertEqual(
            self.run_sec(
                "set", "app", "SEARCH_API_KEY", "-m", "Search service token", "-e", "12h",
                stdin_text=search_val + "\n",
            ).returncode,
            0,
        )
        self.assertEqual(
            self.run_sec("set", "app", "APP_OTHER", stdin_text=app_other_val + "\n").returncode,
            0,
        )
        self.assertEqual(
            self.run_sec("set", "llm", "OPENAI_API_KEY", stdin_text=openai_val + "\n").returncode,
            0,
        )
        self.assertEqual(
            self.run_sec("set", "extra", "BARE_SOURCE", stdin_text=extra_val + "\n").returncode,
            0,
        )

        # Create composite link-only group combining key ref + whole group
        r_link = self.run_sec("link", "worker", "app.SEARCH_API_KEY", "llm")
        self.assertEqual(r_link.returncode, 0, r_link.stderr)
        self.assertIn("Linked worker -> app.SEARCH_API_KEY, llm", r_link.stdout)

        # Bare key auto-canonicalizes to source_group.KEY; comma-separated works too
        r_bare = self.run_sec("link", "composite2", "BARE_SOURCE,default.EXAMPLE_KEY")
        self.assertEqual(r_bare.returncode, 0, r_bare.stderr)
        self.assertIn("Linked composite2 -> extra.BARE_SOURCE, default.EXAMPLE_KEY", r_bare.stdout)

        # List all links and single-group links
        r_all = self.run_sec("link")
        self.assertEqual(r_all.returncode, 0, r_all.stderr)
        self.assertIn("worker -> app.SEARCH_API_KEY, llm", r_all.stdout)
        self.assertIn("composite2 -> extra.BARE_SOURCE, default.EXAMPLE_KEY", r_all.stdout)

        r_one = self.run_sec("link", "worker")
        self.assertEqual(r_one.returncode, 0, r_one.stderr)
        self.assertEqual(r_one.stdout.strip(), "worker -> app.SEARCH_API_KEY, llm")

        r_nolink = self.run_sec("link", "app")
        self.assertEqual(r_nolink.returncode, 0, r_nolink.stderr)
        self.assertIn("(no links for app)", r_nolink.stdout)

        # sec ls renders linked targets with expiry tag + comment, and never leaks _sec_links section
        ls_txt = self.run_sec("ls")
        self.assertEqual(ls_txt.returncode, 0, ls_txt.stderr)
        self.assertIn("[worker]", ls_txt.stdout)
        self.assertRegex(
            ls_txt.stdout,
            r"-> app\.SEARCH_API_KEY\s+\((?:11h59min|12h)\)\s+# Search service token",
        )
        self.assertRegex(ls_txt.stdout, r"-> llm\s+\(group\)")
        self.assertNotIn("[_sec_links]", ls_txt.stdout)
        self.assertNotIn(search_val, ls_txt.stdout)

        # sec ls <link_only_group> succeeds
        ls_worker = self.run_sec("ls", "worker")
        self.assertEqual(ls_worker.returncode, 0, ls_worker.stderr)
        self.assertIn("[worker]", ls_worker.stdout)
        self.assertNotIn("[app]", ls_worker.stdout)

        # sec ls --no-decrypt displays placeholder without ciphertext
        ls_nodec = self.run_sec("ls", "--no-decrypt", "worker")
        self.assertEqual(ls_nodec.returncode, 0, ls_nodec.stderr)
        self.assertIn("(encrypted links)", ls_nodec.stdout)
        self.assertNotIn("ENC[", ls_nodec.stdout)

        # sec ls --json returns groups + links schema cleanly
        ls_json = self.run_sec("ls", "--json")
        self.assertEqual(ls_json.returncode, 0, ls_json.stderr)
        data = json.loads(ls_json.stdout)
        self.assertNotIn("_sec_links", data["groups"])
        self.assertEqual(data["groups"]["worker"], [])
        self.assertEqual(data["links"]["worker"], ["app.SEARCH_API_KEY", "llm"])

        # sec check validates link integrity
        chk = self.run_sec("check")
        self.assertEqual(chk.returncode, 0, chk.stderr)
        self.assertIn("2 linked", chk.stdout)

        # sec run expands linked targets, scrubs unselected APP_OTHER, and redacts linked secrets
        py_run = (
            "import os; "
            f"assert os.environ.get('SEARCH_API_KEY') == {search_val!r}; "
            f"assert os.environ.get('OPENAI_API_KEY') == {openai_val!r}; "
            "assert 'APP_OTHER' not in os.environ; "
            "assert 'EXAMPLE_KEY' not in os.environ; "
            f"print('OUT=' + {search_val!r} + ':' + {openai_val!r})"
        )
        r_run = self.run_sec(
            "run", "worker", "--", sys.executable, "-c", py_run,
            extra_env={"APP_OTHER": app_other_val},
        )
        self.assertEqual(r_run.returncode, 0, r_run.stderr)
        self.assertNotIn(search_val, r_run.stdout)
        self.assertNotIn(openai_val, r_run.stdout)
        self.assertIn("[REDACTED:SEARCH_API_KEY]", r_run.stdout)
        self.assertIn("[REDACTED:OPENAI_API_KEY]", r_run.stdout)

        # sec exec expands worker AND supports worker.KEY target syntax
        r_exec = self.run_sec(
            "exec",
            "worker.SEARCH_API_KEY",
            "--",
            sys.executable,
            "-c",
            "import os; assert 'OPENAI_API_KEY' not in os.environ; print(os.environ['SEARCH_API_KEY'])",
        )
        self.assertEqual(r_exec.returncode, 0, r_exec.stderr)
        self.assertEqual(r_exec.stdout.strip(), search_val)

        # sec env --export and --unset resolve linked groups
        r_env_exp = self.run_sec("env", "--export", "worker")
        self.assertEqual(r_env_exp.returncode, 0, r_env_exp.stderr)
        self.assertIn(f"export SEARCH_API_KEY={search_val}", r_env_exp.stdout)
        self.assertIn(f"export OPENAI_API_KEY={openai_val}", r_env_exp.stdout)
        self.assertNotIn("APP_OTHER", r_env_exp.stdout)

        r_env_unset = self.run_sec("env", "--unset", "worker")
        self.assertEqual(r_env_unset.returncode, 0, r_env_unset.stderr)
        self.assertEqual(
            r_env_unset.stdout.strip(),
            "unset SEARCH_API_KEY OPENAI_API_KEY",
        )

        # sec shell loads linked group cleanly
        r_shell = self.run_sec(
            "shell", "worker",
            stdin_text='printf "%s:%s:%s\\n" "$SEARCH_API_KEY" "$OPENAI_API_KEY" "${APP_OTHER:-}"\nexit\n',
            extra_env={"SHELL": "/bin/sh", "APP_OTHER": app_other_val},
        )
        self.assertEqual(r_shell.returncode, 0, r_shell.stderr)
        self.assertEqual(r_shell.stdout.strip(), f"{search_val}:{openai_val}:")

        # sec get --print resolves worker.SEARCH_API_KEY via TTY
        master_fd, slave_fd = pty.openpty()
        chunks: list[bytes] = []
        stderr_text = ""
        try:
            proc_get = subprocess.Popen(
                [str(SEC_BIN), "get", "--print", "worker.SEARCH_API_KEY"],
                env=self.base_env,
                stdout=slave_fd,
                stderr=subprocess.PIPE,
                close_fds=True,
            )
            os.close(slave_fd)
            slave_fd = -1
            while True:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
            rc_get = proc_get.wait(timeout=15)
            assert proc_get.stderr is not None
            stderr_text = proc_get.stderr.read().decode("utf-8", errors="replace")
            proc_get.stderr.close()
        finally:
            if slave_fd >= 0:
                os.close(slave_fd)
            os.close(master_fd)
        got_out = b"".join(chunks).decode("utf-8", errors="replace").strip()
        self.assertEqual(rc_get, 0, stderr_text)
        self.assertEqual(got_out, search_val)

        # sec shim accepts link-only group (even offline) and injects scoped keys on execution
        real_dir = self.root / "real-bin"
        shim_dir = self.root / "shim-bin"
        real_dir.mkdir()
        shim_dir.mkdir()
        tool = real_dir / "workertool"
        tool.write_text(
            "#!/usr/bin/env sh\n"
            'printf "%s:%s:%s\\n" "${SEARCH_API_KEY:-}" "${OPENAI_API_KEY:-}" "${APP_OTHER:-}"\n',
            encoding="utf-8",
        )
        os.chmod(tool, 0o755)

        r_shim = self.run_sec(
            "shim", "workertool", "worker", "--bin-dir", str(shim_dir),
            extra_env={"SOPS_AGE_KEY_FILE": str(self.root / "nonexistent-age.txt")},
        )
        self.assertEqual(r_shim.returncode, 0, r_shim.stderr)

        shim_env = self.base_env.copy()
        shim_env["APP_OTHER"] = app_other_val
        shim_env["PATH"] = os.pathsep.join(
            [str(shim_dir), str(SEC_BIN.parent), str(real_dir), shim_env.get("PATH", "")]
        )
        r_shim_run = subprocess.run(
            [str(shim_dir / "workertool")], env=shim_env, capture_output=True, text=True
        )
        self.assertEqual(r_shim_run.returncode, 0, r_shim_run.stderr)
        self.assertEqual(r_shim_run.stdout.strip(), f"{search_val}:{openai_val}:")

    def test_link_rotation_direct_keys_and_expiry_propagation(self) -> None:
        self.init_store()
        v1 = "rot-v1-secret-111"
        v2 = "rot-v2-secret-222"
        exp_val = "expired-source-secret-333"
        local_val = "worker-direct-local-444"

        self.assertEqual(self.run_sec("set", "app", "ROT_KEY", stdin_text=v1 + "\n").returncode, 0)
        self.assertEqual(
            self.run_sec(
                "set", "temp", "EXPIRED_KEY", "-e", "2020-01-01T00:00:00Z",
                stdin_text=exp_val + "\n",
            ).returncode,
            0,
        )
        self.assertEqual(self.run_sec("set", "worker", "WORKER_LOCAL", stdin_text=local_val + "\n").returncode, 0)
        self.assertEqual(self.run_sec("link", "worker", "ROT_KEY", "temp.EXPIRED_KEY").returncode, 0)

        # Expired linked key shows (expired) in sec ls and is scrubbed/skipped at runtime
        ls_worker = self.run_sec("ls", "worker")
        self.assertEqual(ls_worker.returncode, 0, ls_worker.stderr)
        self.assertRegex(ls_worker.stdout, r"-> temp\.EXPIRED_KEY\s+\(expired\)")
        self.assertIn("WORKER_LOCAL", ls_worker.stdout)

        r_run = self.run_sec(
            "run",
            "worker",
            "--",
            sys.executable,
            "-c",
            (
                "import os; "
                f"assert os.environ.get('ROT_KEY') == {v1!r}; "
                f"assert os.environ.get('WORKER_LOCAL') == {local_val!r}; "
                "assert 'EXPIRED_KEY' not in os.environ; print('OK')"
            ),
            extra_env={"EXPIRED_KEY": exp_val},
        )
        self.assertEqual(r_run.returncode, 0, r_run.stderr)
        self.assertEqual(r_run.stdout.strip(), "OK")

        # Rotating source key immediately propagates through linked group
        self.assertEqual(self.run_sec("set", "app", "ROT_KEY", stdin_text=v2 + "\n").returncode, 0)
        r_rot = self.run_sec(
            "exec", "worker", "--", sys.executable, "-c",
            "import os; print(os.environ['ROT_KEY'])",
        )
        self.assertEqual(r_rot.returncode, 0, r_rot.stderr)
        self.assertEqual(r_rot.stdout.strip(), v2)

        # Renewing expired source key re-enables injection via linked group
        self.assertEqual(self.run_sec("set", "temp", "EXPIRED_KEY", "-e", "24h", stdin_text="").returncode, 0)
        r_ren = self.run_sec(
            "exec", "worker", "--", sys.executable, "-c",
            "import os; print(os.environ['EXPIRED_KEY'])",
        )
        self.assertEqual(r_ren.returncode, 0, r_ren.stderr)
        self.assertEqual(r_ren.stdout.strip(), exp_val)

    def test_transitive_cycles_validation_and_removal(self) -> None:
        self.init_store()
        self.assertEqual(self.run_sec("set", "l1", "KEY_A", stdin_text="val-a-111\n").returncode, 0)
        self.assertEqual(self.run_sec("set", "l1", "KEY_B", stdin_text="val-b-222\n").returncode, 0)

        # Multi-hop transitive links resolve cleanly
        self.assertEqual(self.run_sec("link", "l2", "l1.KEY_A").returncode, 0)
        self.assertEqual(self.run_sec("link", "l3", "l2").returncode, 0)
        r_trans = self.run_sec(
            "exec", "l3", "--", sys.executable, "-c",
            "import os; assert 'KEY_B' not in os.environ; print(os.environ['KEY_A'])",
        )
        self.assertEqual(r_trans.returncode, 0, r_trans.stderr)
        self.assertEqual(r_trans.stdout.strip(), "val-a-111")

        # Reject self-links, key self-links, transitive cycles, reserved names, unknown targets
        for bad_args in (
            ("link", "l1", "l1"),
            ("link", "l1", "l1.KEY_A"),
            ("link", "l1", "l3"),
            ("link", "l2", "l3"),
            ("link", "all", "l1"),
            ("link", "l3", "all"),
            ("link", "_sec_links", "l1"),
            ("link", "l3", "nonexistent"),
            ("link", "-d"),
        ):
            bad = self.run_sec(*bad_args)
            self.assertNotEqual(bad.returncode, 0, f"expected failure for {bad_args}")

        # Verify store remained valid and clean
        self.assertEqual(self.run_sec("check").returncode, 0)

        # Partial removal by bare key name, then full removal
        self.assertEqual(self.run_sec("link", "l2", "l1.KEY_B").returncode, 0)
        rm1 = self.run_sec("link", "-d", "l2", "KEY_A")
        self.assertEqual(rm1.returncode, 0, rm1.stderr)
        self.assertEqual(self.run_sec("link", "l2").stdout.strip(), "l2 -> l1.KEY_B")

        rm_all_l3 = self.run_sec("link", "-d", "l3")
        self.assertEqual(rm_all_l3.returncode, 0, rm_all_l3.stderr)
        self.assertIn("Cleared links for l3", rm_all_l3.stdout)
        self.assertNotEqual(self.run_sec("link", "-d", "l3").returncode, 0)

        rm_last_l2 = self.run_sec("link", "-d", "l2", "l1.KEY_B")
        self.assertEqual(rm_last_l2.returncode, 0, rm_last_l2.stderr)
        self.assertEqual(self.run_sec("link").stdout.strip(), "(no links configured)")
        self.assertEqual(self.run_sec("check").returncode, 0)

    def test_explain_and_filters_follow_shared_link_paths(self):
        self.init_store()
        for args in (("set", "app", "OLD", "-e", "2020-01-01"),
                     ("set", "app", "SOON", "-e", "12h"),
                     ("set", "app", "LATER", "-e", "30d"),
                     ("link", "left", "app"), ("link", "right", "app"),
                     ("link", "top", "left", "right", "default")):
            result = self.run_sec(*args, stdin_text="private-example-value")
            self.assertEqual(result.returncode, 0, result.stderr)
        explanation = self.run_sec("explain", "top", "--json")
        self.assertEqual(explanation.returncode, 0, explanation.stderr)
        self.assertNotIn("private-example-value", explanation.stdout)
        data = json.loads(explanation.stdout)
        self.assertEqual((data["active"], data["skipped"]), (3, 1))
        rows = {row["key"]: row for row in data["keys"]}
        self.assertEqual(rows["OLD"]["status"], "expired")
        self.assertEqual(rows["SOON"]["source"], "app")
        self.assertEqual(rows["SOON"]["via"], ["top", "right", "app"])
        text = self.run_sec("explain", "top.SOON,OLD").stdout
        self.assertIn("top -> right -> app", text)
        self.assertIn("1 active, 1 skipped", text)
        for flags, expected in ((("--expired",), "OLD"), (("--expires-within", "7d"), "SOON")):
            filtered = self.run_sec("ls", "top", "--json", *flags)
            self.assertEqual([e["key"] for e in json.loads(filtered.stdout)["groups"]["top"]], [expected])
            global_list = self.run_sec("ls", *flags).stdout
            self.assertIn(expected, global_list)
            self.assertNotIn("LATER", global_list)
            self.assertNotIn("EXAMPLE_KEY", global_list)
        for flags in (("--expired", "--no-decrypt"), ("--expires-within", "never"), ("--expires-within", "0m")):
            self.assertNotEqual(self.run_sec("ls", *flags).returncode, 0)

        for target in ("top", "OLD", "missing"):
            refused = self.run_sec("run", "--strict", target, "--", "echo", "started")
            self.assertNotEqual(refused.returncode, 0)
            self.assertEqual(refused.stdout, "")
        ok = self.run_sec("run", "--strict", "top.SOON", "--", "echo", "started")
        self.assertEqual(ok.stdout, "started\n")

    def test_link_removal_prunes_only_invalid_downstream_targets(self):
        self.init_store()
        for args in (("import", "app", "-"), ("link", "mid", "app.A", "app.B"),
                     ("link", "top", "mid.A", "mid.B"), ("link", "end", "top"),
                     ("link", "-d", "mid", "A")):
            result = self.run_sec(*args, stdin_text="A=first\nB=second\n")
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.run_sec("link", "top").stdout.strip(), "top -> mid.B")
        self.assertEqual(self.run_sec("link", "-d", "mid").returncode, 0)
        self.assertEqual(self.run_sec("link").stdout.strip(), "(no links configured)")
        self.assertEqual(self.run_sec("check").returncode, 0)

    def test_unset_prunes_dangling_links_and_check_catches_corruption(self) -> None:
        self.init_store()
        self.assertEqual(self.run_sec("set", "app", "K1", stdin_text="v1\n").returncode, 0)
        self.assertEqual(self.run_sec("set", "app", "K2", stdin_text="v2\n").returncode, 0)
        self.assertEqual(self.run_sec("set", "solo", "K_SOLO", stdin_text="vs\n").returncode, 0)

        self.assertEqual(self.run_sec("link", "mid", "app.K1", "app.K2").returncode, 0)
        self.assertEqual(self.run_sec("link", "top", "mid.K1").returncode, 0)
        self.assertEqual(self.run_sec("link", "holder", "solo").returncode, 0)

        # Removing app.K1 prunes app.K1 from mid and transitively removes top
        u1 = self.run_sec("unset", "app", "K1")
        self.assertEqual(u1.returncode, 0, u1.stderr)
        self.assertIn("Pruned dangling link(s) from mid: app.K1", u1.stdout)
        self.assertIn("Pruned dangling link(s) from top: mid.K1", u1.stdout)
        self.assertEqual(self.run_sec("link", "mid").stdout.strip(), "mid -> app.K2")
        self.assertNotIn("top ->", self.run_sec("link").stdout)
        self.assertEqual(self.run_sec("check").returncode, 0)

        # Removing solo's only key removes solo group AND prunes holder's group link
        u2 = self.run_sec("unset", "solo", "K_SOLO")
        self.assertEqual(u2.returncode, 0, u2.stderr)
        self.assertIn("Pruned dangling link(s) from holder: solo", u2.stdout)
        self.assertEqual(self.run_sec("check").returncode, 0)

        # Corrupt _sec_links manually via sops set -> sec check must flag it
        corrupt = subprocess.run(
            [
                "sops", "set", "--value-stdin", str(self.sec_file), '["_sec_links"]["broken"]',
            ],
            input=json.dumps("missing.NO_SUCH_KEY"),
            env=self.base_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(corrupt.returncode, 0, corrupt.stderr)
        chk_bad = self.run_sec("check")
        self.assertNotEqual(chk_bad.returncode, 0)
        self.assertIn("dangling link target", chk_bad.stderr)

    def test_completions_include_link_subcommand_and_link_only_groups(self) -> None:
        self.init_store()
        self.assertEqual(self.run_sec("set", "app", "MY_KEY", stdin_text="v1\n").returncode, 0)
        self.assertEqual(self.run_sec("link", "worker", "app.MY_KEY").returncode, 0)

        for sh_name in ("zsh", "bash"):
            hook = self.run_sec("hook", sh_name)
            self.assertEqual(hook.returncode, 0, hook.stderr)
            self.assertIn("link", hook.stdout)
            self.assertIn("_sec_links", hook.stdout)

        # Verify bash _sec_targets extracts groups, keys, and link-only groups while hiding _sec_* headers
        bash_probe = (
            'eval "$(sec hook bash)"\n'
            '_sec_targets\n'
        )
        res = subprocess.run(
            ["bash", "-c", bash_probe],
            env={**self.base_env, "PATH": f"{SEC_BIN.parent}:{os.environ.get('PATH', '')}"},
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        items = res.stdout.splitlines()
        self.assertIn("app", items)
        self.assertIn("MY_KEY", items)
        self.assertIn("worker", items)
        self.assertNotIn("_sec_links", items)
        self.assertNotIn("_sec_expires", items)


if __name__ == "__main__":
    unittest.main()
