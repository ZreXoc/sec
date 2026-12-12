"""Offline regression checks for user-local dependency setup."""

import hashlib
import io
import os
import unittest
from unittest.mock import patch

from helpers import SecTestCase
from sec import deps


class DependencyTests(SecTestCase):
    def test_init_download_needs_explicit_terminal_consent(self):
        for tty, answer, allowed in ((False, "yes\n", False), (True, "", False),
                                     (True, "\n", False), (True, "n\n", False),
                                     (True, "Y\n", True), (True, "yes\n", True)):
            with self.subTest(tty=tty, answer=answer), patch("sys.stdin") as stdin, \
                    patch("sys.stderr", new_callable=io.StringIO) as stderr, \
                    patch.object(deps, "_install") as install:
                stdin.isatty.return_value = tty
                stdin.readline.return_value = answer
                missing = ["sops", "age-keygen"]
                if allowed:
                    deps.confirm_install(missing)
                    self.assertEqual([c.args[0] for c in install.call_args_list], missing)
                else:
                    with self.assertRaises(SystemExit):
                        deps.confirm_install(missing)
                    install.assert_not_called()
                self.assertEqual(stderr.getvalue().count("[y/N]"), int(tty))
                self.assertEqual(stdin.readline.call_count, int(tty))

    def test_missing_dependency_and_no_clobber(self):
        env = {"XDG_DATA_HOME": str(self.root), "PATH": str(self.root)}
        with patch.dict(os.environ, env), patch("platform.system", return_value="Linux"), \
                patch("platform.machine", return_value="x86_64"):
            with self.assertRaises(SystemExit):
                deps.require_tool("sops")
            dest = self.root / "sec/bin/sops"
            with patch("urllib.request.urlopen", return_value=io.BytesIO(b"wrong")):
                with self.assertRaises(SystemExit):
                    deps._install("sops")
            self.assertFalse(dest.exists())
            dest.write_bytes(b"existing")
            with patch.dict(deps._DIGESTS["sops"], {"linux-amd64": hashlib.sha256(b"new").hexdigest()}), \
                    patch("urllib.request.urlopen", return_value=io.BytesIO(b"new")):
                with self.assertRaises(SystemExit):
                    deps._install("sops")
            self.assertEqual(dest.read_bytes(), b"existing")

    def test_system_first_and_offline_repeat_install(self):
        private = self.root / "sec/bin"
        private.mkdir(parents=True)
        for path in (self.root / "sops", private / "sops", private / "age-keygen"):
            path.touch(mode=0o700)
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(self.root), "PATH": str(self.root)}):
            self.assertEqual(deps.require_tool("sops"), str(self.root / "sops"))
            self.assertEqual(deps.require_tool("age-keygen"), str(private / "age-keygen"))
            with patch("platform.machine", return_value="unknown"), self.assertRaises(SystemExit):
                deps._install("sops")
        result = self.run_sec("deps", "install", extra_env={"XDG_DATA_HOME": str(self.root)})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Downloading", result.stderr)


if __name__ == "__main__":
    unittest.main()
