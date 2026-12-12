"""Tests for store initialization, listing, consistency checks, and key removal."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import unittest
from unittest.mock import patch

from helpers import SecTestCase
from sec.store import decrypt_all, parse_yaml_meta_and_extras_text


class StoreTests(SecTestCase):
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

    def test_init_leaves_existing_parent_permissions_alone(self) -> None:
        for parent in (self.age_key_file.parent, self.sec_file.parent):
            parent.mkdir(parents=True)
            parent.chmod(0o750)

        self.init_store()

        for parent in (self.age_key_file.parent, self.sec_file.parent):
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o750)
        self.assertEqual(stat.S_IMODE(self.age_key_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.sec_file.stat().st_mode), 0o600)

    def test_check_and_run_accept_inline_age_key_without_inheriting_it(self) -> None:
        self.init_store()
        env = {"SOPS_AGE_KEY": self.age_key_file.read_text(encoding="utf-8")}
        self.age_key_file.unlink()

        checked = self.run_sec("check", extra_env=env)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        child = self.run_sec(
            "run", "EXAMPLE_KEY", "--", "sh", "-c",
            'test -n "$EXAMPLE_KEY" && test -z "${SOPS_AGE_KEY+x}"',
            extra_env=env,
        )
        self.assertEqual(child.returncode, 0, child.stderr)

    def test_metadata_ignores_multiline_values_and_keeps_key_comments(self) -> None:
        text = (
            "app:\n"
            "    # Block description\n"
            "    BLOCK: |-\n"
            "        # private-block-text\n"
            "        FAKE_BLOCK_KEY: private\n"
            "    # Folded description\n"
            "    FOLDED: >-\n"
            "        # private-folded-text\n"
            "    QUOTED: 'start\n"
            "\n"
            "    # private-quoted-text with an escaped '' quote\n"
            "    FAKE_QUOTED_KEY: private'\n"
            '    DOUBLE: "start with an escaped \\"\n'
            "    # private-double-text\n"
            '    FAKE_DOUBLE_KEY: private"\n'
            "    # ENC[encrypted-comment]\n"
            "    # Actual line one\n"
            "    # Actual line two\n"
            '    "AFTER": "value"\n'
            "_sec_expires:\n"
            "    AFTER: '2099-12-01T00:00:00Z' # expiry note\n"
            "    BLOCK: |- \n"
            "        FAKE_EXPIRY: '2099-12-01T00:00:00Z'\n"
            "_sec_links:\n"
            '    view: "app.AFTER,app.FOLDED" # link note\n'
            "    malformed: not.a.valid.target\n"
            '    multiline: "start\n'
            '    fake: app.BLOCK"\n'
            "sops:\n"
            "    IGNORED: value\n"
        )
        meta, expires, links = parse_yaml_meta_and_extras_text(text)
        self.assertEqual(meta, {"app": [
            ("BLOCK", "Block description"),
            ("FOLDED", "Folded description"),
            ("QUOTED", ""),
            ("DOUBLE", ""),
            ("AFTER", "Actual line one; Actual line two"),
        ]})
        self.assertEqual(expires, {"AFTER": "2099-12-01T00:00:00Z"})
        self.assertEqual(links, {"view": ["app.AFTER", "app.FOLDED"]})

    def test_ls_never_prints_multiline_secret_content(self) -> None:
        self.init_store()
        value = "start\n# private-comment-shaped-text\nFAKE_KEY: private-key-shaped-text\nend"
        saved = self.run_sec("set", "app", "BLOCK", "-m", "Public description", stdin_text=value)
        self.assertEqual(saved.returncode, 0, saved.stderr)

        listed = self.run_sec("ls", "app", "--json")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertEqual(json.loads(listed.stdout)["groups"]["app"], [
            {"key": "BLOCK", "description": "Public description"},
        ])
        self.assertNotIn("private-", listed.stdout)

    def test_decrypt_rejects_bad_names_and_non_string_values_without_echoing_them(self) -> None:
        self.sec_file.parent.mkdir()
        self.sec_file.touch()
        cases = [
            ({"private-name!": {}}, "invalid group name"),
            ({"app": {"private-name!": "value"}}, "invalid key name"),
            ({"app": {"KEY\n": "value"}}, "invalid key name"),
            ({"app": {"KEY": ["private-content"]}}, "must be a string"),
            ({"app": {"KEY": None}}, "must be a string"),
            ({"app": {"KEY": 42}}, "must be a string"),
            ({"app": {"KEY": True}}, "must be a string"),
            ({"_sec_expires": {"private-name!": "date"}}, "invalid key name"),
            ({"_sec_links": {"bad": "private-target!"}}, "invalid link target"),
        ]
        for data, message in cases:
            with self.subTest(message=message):
                proc = subprocess.CompletedProcess(["sops"], 0, json.dumps(data), "")
                with patch("shutil.which", return_value="/fixture/sops"), patch(
                    "subprocess.run", return_value=proc
                ), contextlib.redirect_stderr(io.StringIO()) as stderr:
                    with self.assertRaises(SystemExit):
                        decrypt_all(self.sec_file)
                self.assertIn(message, stderr.getvalue())
                self.assertNotIn("private-", stderr.getvalue())

    def test_decrypt_does_not_echo_backend_diagnostics(self) -> None:
        self.sec_file.parent.mkdir()
        self.sec_file.touch()
        proc = subprocess.CompletedProcess(["sops"], 1, "", "parse error near private-content")
        with patch("shutil.which", return_value="/fixture/sops"), patch(
            "subprocess.run", return_value=proc
        ), contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit):
                decrypt_all(self.sec_file)

        self.assertIn("failed to decrypt", stderr.getvalue())
        self.assertNotIn("private-content", stderr.getvalue())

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

    def test_check_fails_on_loose_permissions(self) -> None:
        self.init_store()
        os.chmod(self.sec_file, 0o644)
        res = self.run_sec("check")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("0600", res.stderr)


if __name__ == "__main__":
    unittest.main()
