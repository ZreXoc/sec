"""Tests for store initialization, listing, consistency checks, and key removal."""

from __future__ import annotations

import json
import os
import stat
import unittest

from helpers import SecTestCase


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
