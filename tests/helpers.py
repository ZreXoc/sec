"""Shared isolated test harness for `sec` integration tests."""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SEC_BIN = REPO_ROOT / "bin" / "sec"


class SecTestCase(unittest.TestCase):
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
