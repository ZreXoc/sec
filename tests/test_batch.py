"""Batch editing of isolated test stores and canonical YAML edge cases."""

from __future__ import annotations

import json
import os
import shutil
import unittest
from unittest.mock import patch

from helpers import SecTestCase
from sec.batch import _edit_yaml, apply_changes
from sec.store import decrypt_all


class BatchEditorTests(unittest.TestCase):
    def test_mixed_changes_preserve_literal_and_unrelated_comments(self):
        source = (
            '# store heading\n'
            '"123":\n'
            '  # removed along with OLD\n'
            '  OLD: delete\n'
            '  # replaced description\n'
            '  FLAG: original#value # inline note\n'
            '  # unrelated description\n'
            '  KEEP: |2+\n'
            '    A: value\n'
            '    # part of the secret, not YAML metadata\n'
            '\n'
            '_sec_expires:\n'
            '  OLD: "2030-01-01T00:00:00Z"\n'
            '_sec_links:\n'
            '  "123": OLD\n'
        )
        self.assertEqual(
            _edit_yaml(
                source,
                {"123": {"OLD": None, "FLAG": "false", "NEW": "first\nsecond"},
                 "_sec_expires": {"OLD": None}, "_sec_links": {"123": "NEW"}},
                {"123": {"FLAG": "first note\nsecond note"}},
            ),
            '# store heading\n'
            '"123":\n'
            '  # first note\n'
            '  # second note\n'
            '  FLAG: "false" # inline note\n'
            '  # unrelated description\n'
            '  KEEP: |2+\n'
            '    A: value\n'
            '    # part of the secret, not YAML metadata\n'
            '\n'
            '  "NEW": "first\\nsecond"\n'
            '_sec_links:\n'
            '  "123": "NEW"\n',
        )

    def test_replacing_final_literal_discards_its_content_only(self):
        self.assertEqual(
            _edit_yaml('group:\n    KEY: |+ # note\n        old\n\n...\n',
                       {"group": {"KEY": "new"}}, {}),
            'group:\n    KEY: "new" # note\n...\n',
        )

    def test_rejects_nested_mapping_and_multiple_documents(self):
        for source in ("group:\n    KEY:\n        nested: value\n",
                       "group:\n    KEY: value\n---\nother:\n    KEY: value\n"):
            with self.subTest(source=source), self.assertRaises(ValueError):
                _edit_yaml(source, {"group": {"KEY": "replace"}}, {})


class BatchStoreTests(SecTestCase):
    def test_batch_roundtrips_empty_store_and_numeric_group(self):
        self.init_store()
        staged = self.root / "staged.yaml"
        shutil.copyfile(self.sec_file, staged)
        multiline = " leading space\n  nested: value\n# literal hash\n\n"
        with patch.dict(os.environ, self.base_env, clear=True):
            apply_changes(staged, {"default": {"EXAMPLE_KEY": None}})
            self.assertEqual(decrypt_all(staged)[0], {})

            apply_changes(
                staged,
                {"123": {"MULTI": multiline, "FLAG": "true"},
                 "_sec_links": {"456": "123"}},
                {"123": {"FLAG": "keep", "MULTI": "remove"}},
            )
            apply_changes(staged, {}, {"123": {"MULTI": ""}})
            groups, _, _, links = decrypt_all(staged)
            self.assertEqual(groups, {"123": {"MULTI": multiline, "FLAG": "true"}})
            self.assertEqual(links, {"456": ["123"]})
        result = self.run_sec("ls", "--json", extra_env={"SEC_FILE": str(staged)})
        self.assertEqual(result.returncode, 0, result.stderr)
        entries = json.loads(result.stdout)["groups"]["123"]
        self.assertEqual(
            {entry["key"]: entry["description"] for entry in entries},
            {"MULTI": "", "FLAG": "keep"},
        )
