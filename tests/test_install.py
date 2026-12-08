"""Tests for `--version`, local `--symlink`/`--copy` installs, and piped remote installation."""

from __future__ import annotations

import os
import pathlib
import subprocess
import tarfile
import tempfile
import unittest

from helpers import REPO_ROOT, SEC_BIN


class InstallTests(unittest.TestCase):
    def test_cli_version_matches_package_version(self) -> None:
        pkg_ver = subprocess.run(
            ["python3", "-B", "-c", "import sec; print(sec.__version__)"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

        for flag in ("--version", "-V"):
            proc = subprocess.run(
                [str(SEC_BIN), flag],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), f"sec {pkg_ver}")

    def test_install_local_symlink_copy_and_uninstall(self) -> None:
        installer = REPO_ROOT / "install.sh"
        with tempfile.TemporaryDirectory(prefix="sec-install-local-") as tmp:
            root = pathlib.Path(tmp)
            env = {
                **os.environ,
                "HOME": str(root / "home"),
                "XDG_CACHE_HOME": str(root / "cache"),
                "XDG_DATA_HOME": str(root / "data"),
            }

            sym_bin = root / "sym-bin"
            sym_skill = root / "sym-skill"
            r_sym = subprocess.run(
                [str(installer), "--bin-dir", str(sym_bin), "--skill-dir", str(sym_skill)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_sym.returncode, 0, r_sym.stderr)
            self.assertTrue((sym_bin / "sec").is_symlink())
            self.assertTrue((sym_skill).is_symlink())
            self.assertEqual((sym_bin / "sec").resolve(), (REPO_ROOT / "bin" / "sec").resolve())

            v_sym = subprocess.run([str(sym_bin / "sec"), "--version"], env=env, capture_output=True, text=True)
            self.assertEqual(v_sym.returncode, 0, v_sym.stderr)
            self.assertTrue(v_sym.stdout.strip().startswith("sec "))

            u_sym = subprocess.run(
                [str(installer), "--bin-dir", str(sym_bin), "--skill-dir", str(sym_skill), "--uninstall"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(u_sym.returncode, 0, u_sym.stderr)
            self.assertFalse((sym_bin / "sec").exists())
            self.assertFalse(sym_skill.exists())

            copy_bin = root / "copy-bin"
            copy_skill = root / "copy-skill"
            r_copy = subprocess.run(
                [str(installer), "--copy", "--bin-dir", str(copy_bin), "--skill-dir", str(copy_skill)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_copy.returncode, 0, r_copy.stderr)
            self.assertFalse((copy_bin / "sec").is_symlink())
            self.assertTrue((copy_bin / "sec").is_file())
            self.assertTrue((root / "data" / "sec" / "sec" / "cli.py").is_file())
            self.assertTrue((copy_skill / "SKILL.md").is_file())

            h_copy = subprocess.run(
                [str(copy_bin / "sec"), "hook", "zsh"], env=env, capture_output=True, text=True
            )
            self.assertEqual(h_copy.returncode, 0, h_copy.stderr)
            self.assertIn("_sec()", h_copy.stdout)

            u_copy = subprocess.run(
                [str(installer), "--bin-dir", str(copy_bin), "--skill-dir", str(copy_skill), "--uninstall"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(u_copy.returncode, 0, u_copy.stderr)
            self.assertFalse((copy_bin / "sec").exists())
            self.assertFalse((root / "data" / "sec").exists())
            self.assertFalse(copy_skill.exists())

    def test_install_piped_remote_tarball_and_uninstall(self) -> None:
        installer_text = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="sec-install-remote-") as tmp:
            root = pathlib.Path(tmp)
            tarball = root / "sec-main.tar.gz"
            with tarfile.open(tarball, "w:gz") as tf:
                for rel in ("bin", "sec", "skills"):
                    tf.add(
                        REPO_ROOT / rel,
                        arcname=f"sec-main/{rel}",
                        filter=lambda ti: None if "__pycache__" in ti.name else ti,
                    )

            r_bin = root / "remote-bin"
            r_data = root / "remote-data"
            r_skill = root / "remote-skill"
            base_env = {
                **os.environ,
                "HOME": str(root / "home"),
                "XDG_CACHE_HOME": str(root / "cache"),
                "XDG_DATA_HOME": str(r_data),
            }

            # Reject --symlink when piped remotely
            r_sym_err = subprocess.run(
                ["bash", "-s", "--", "--symlink", "--bin-dir", str(r_bin)],
                input=installer_text,
                cwd="/tmp",
                env={**base_env, "SEC_TARBALL_URL": tarball.as_uri()},
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_sym_err.returncode, 2)
            self.assertIn("--symlink requires a local git checkout", r_sym_err.stderr)

            # Remote piped install (copies binary, package, and skill cleanly)
            r_inst = subprocess.run(
                ["bash", "-s", "--", "--bin-dir", str(r_bin), "--skill-dir", str(r_skill)],
                input=installer_text,
                cwd="/tmp",
                env={**base_env, "SEC_TARBALL_URL": tarball.as_uri()},
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_inst.returncode, 0, r_inst.stderr)
            self.assertIn("Installed skill (copy):", r_inst.stdout)
            for line in r_inst.stdout.splitlines():
                if line.startswith("Installed skill"):
                    self.assertNotIn("->", line)

            installed_bin = r_bin / "sec"
            self.assertTrue(installed_bin.is_file())
            self.assertFalse(installed_bin.is_symlink())
            self.assertTrue((r_data / "sec" / "sec" / "cli.py").is_file())
            self.assertTrue((r_skill / "SKILL.md").is_file())

            r_ver = subprocess.run([str(installed_bin), "--version"], env=base_env, capture_output=True, text=True)
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
            r_hook = subprocess.run([str(installed_bin), "hook", "bash"], env=base_env, capture_output=True, text=True)
            self.assertEqual(r_hook.returncode, 0, r_hook.stderr)
            self.assertIn("_sec_complete()", r_hook.stdout)

            # Piped --uninstall works offline without downloading tarball
            r_uninst = subprocess.run(
                ["bash", "-s", "--", "--bin-dir", str(r_bin), "--skill-dir", str(r_skill), "--uninstall"],
                input=installer_text,
                cwd="/tmp",
                env=base_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_uninst.returncode, 0, r_uninst.stderr)
            self.assertNotIn("Fetching", r_uninst.stdout)
            self.assertFalse(installed_bin.exists())
            self.assertFalse((r_data / "sec").exists())
            self.assertFalse(r_skill.exists())


if __name__ == "__main__":
    unittest.main()
