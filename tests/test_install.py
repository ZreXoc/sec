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
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="sec-install-")
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.bin = self.root / "bin" / "sec"
        self.data = self.root / "data" / "sec"
        self.skill = self.root / "skill"
        self.env = {
            **os.environ,
            "HOME": str(self.root / "home"),
            "XDG_CACHE_HOME": str(self.root / "cache"),
            "XDG_DATA_HOME": str(self.data.parent),
        }

    def install(self, *options: str, installer: pathlib.Path = REPO_ROOT / "install.sh") -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(installer), "--bin-dir", str(self.bin.parent), "--skill-dir", str(self.skill), *options],
            env=self.env,
            capture_output=True,
            text=True,
        )

    def test_unmanaged_destinations_survive_install_and_uninstall(self) -> None:
        self.bin.parent.mkdir()
        missing = self.root / "missing"
        self.bin.symlink_to(missing)
        for flag in ("--copy", "--uninstall"):
            result = self.install(flag)
            if flag == "--copy":
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(str(self.bin), result.stderr)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.readlink(self.bin), str(missing))
        self.bin.unlink()

        # A nested collision must be found before installing the binary or skill.
        cli = self.data / "sec" / "cli.py"
        cli.parent.mkdir(parents=True)
        cli.write_text("owner's data\n", encoding="utf-8")
        self.skill.mkdir()
        skill_note = self.skill / "note"
        skill_note.write_text("owner's skill note\n", encoding="utf-8")
        result = self.install("--copy")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(str(cli), result.stderr)
        self.assertFalse(self.bin.exists())
        self.assertFalse((self.skill / "SKILL.md").exists())
        result = self.install("--uninstall")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(cli.read_text(encoding="utf-8"), "owner's data\n")
        self.assertEqual(skill_note.read_text(encoding="utf-8"), "owner's skill note\n")

    def test_copy_upgrade_removes_stale_files_but_keeps_nested_user_files(self) -> None:
        checkout = self.root / "checkout"
        checkout.mkdir()
        installer = checkout / "install.sh"
        installer.write_bytes((REPO_ROOT / "install.sh").read_bytes())
        for name in ("bin/sec", "sec/cli.py", "sec/nested/old.py", "skills/sec/SKILL.md"):
            source = checkout / name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text("version one\n", encoding="utf-8")

        result = self.install("--copy", installer=installer)
        self.assertEqual(result.returncode, 0, result.stderr)
        nested = self.data / "sec" / "nested"
        for parent in (nested, self.skill):
            (parent / "notes").mkdir()
            (parent / "notes" / "user.txt").write_text("keep me\n", encoding="utf-8")
        (checkout / "sec" / "nested" / "old.py").unlink()
        (checkout / "sec" / "cli.py").write_text("version two\n", encoding="utf-8")

        for _ in range(2):
            result = self.install("--copy", installer=installer)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((nested / "old.py").exists())
            self.assertEqual((self.data / "sec" / "cli.py").read_text(encoding="utf-8"), "version two\n")

        # A copy-to-link upgrade cannot replace a directory with unmanaged contents.
        result = self.install("--symlink", installer=installer)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(str(self.skill), result.stderr)
        self.assertTrue(self.bin.is_file())
        self.assertFalse(self.bin.is_symlink())
        self.assertTrue((self.skill / "SKILL.md").is_file())

        result = self.install("--uninstall")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.bin.exists())
        self.assertFalse((self.data / "sec" / "cli.py").exists())
        self.assertFalse((self.skill / "SKILL.md").exists())
        for parent in (nested, self.skill):
            self.assertEqual((parent / "notes" / "user.txt").read_text(encoding="utf-8"), "keep me\n")

    def test_uninstall_preserves_modified_files_and_replaced_symlinks(self) -> None:
        result = self.install("--copy")
        self.assertEqual(result.returncode, 0, result.stderr)
        cli = self.data / "sec" / "cli.py"
        cli.write_text("local work\n", encoding="utf-8")
        result = self.install("--copy")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(str(cli), result.stderr)

        self.bin.unlink()
        self.bin.symlink_to(self.root / "other-tool")
        moved_skill = self.root / "moved-skill"
        self.skill.rename(moved_skill)
        self.skill.symlink_to(moved_skill, target_is_directory=True)
        result = self.install("--uninstall")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(os.readlink(self.bin), str(self.root / "other-tool"))
        self.assertEqual(os.readlink(self.skill), str(moved_skill))
        self.assertTrue((moved_skill / "SKILL.md").is_file())
        self.assertEqual(cli.read_text(encoding="utf-8"), "local work\n")

    def test_mode_changes_and_no_skill(self) -> None:
        result = self.install("--symlink")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.install("--copy", "--no-skill")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.bin.is_symlink())
        self.assertTrue(self.skill.is_symlink())

        result = self.install("--uninstall", "--no-skill")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.bin.exists())
        self.assertFalse((self.data / "sec").exists())
        self.assertTrue(self.skill.is_symlink())

        result = self.install("--copy")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.skill.is_symlink())

        result = self.install("--symlink")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.bin.is_symlink())
        self.assertTrue(self.skill.is_symlink())
        self.assertFalse((self.data / "sec").exists())

        result = self.install("--uninstall")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.bin.is_symlink())
        self.assertFalse(self.skill.is_symlink())
        self.assertFalse(self.data.exists())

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
