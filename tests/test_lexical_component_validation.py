"""Every path decision observes current filesystem state, including on repeated names."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bridge.mac_local import domain, package_identity


class LexicalComponentValidation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.leaf = self.root / 'sample'
        self.leaf.write_text('a')

    def test_every_parent_is_listed_on_both_calls(self):
        real = os.listdir
        seen = []
        def listing(path):
            seen.append(Path(path))
            return real(path)
        parents = list(reversed(self.leaf.parents))
        with patch.object(domain.os, 'listdir', listing):
            for _ in range(2):
                self.assertEqual(domain.checked_path(self.leaf), self.leaf)
        self.assertEqual(seen, parents + parents)

    def test_new_sibling_aliases_are_rejected(self):
        # Inject actual filesystem spellings without depending on volume case mode.
        spellings = [('sample', 'SAMPLE'), ('K', '\u212a'), ('\u00e9', 'e\u0301')]
        real = os.listdir
        for requested, alias in spellings:
            with self.subTest(requested=requested):
                path = self.root / requested
                domain.checked_path(path, exists=False)
                def listing(parent):
                    names = real(parent)
                    return names + [alias] if Path(parent) == self.root else names
                with patch.object(domain.os, 'listdir', listing):
                    with self.assertRaisesRegex(domain.Rejected, 'Case/Unicode path alias'):
                        domain.checked_path(path, exists=False)

    def test_parent_replaced_by_symlink_is_rejected(self):
        parent = self.root / 'owned'
        parent.mkdir()
        child = parent / 'item'
        child.touch()
        domain.checked_path(child)
        destination = self.root / 'moved'
        parent.rename(destination)
        parent.symlink_to(destination)
        with self.assertRaisesRegex(domain.Rejected, 'Symlink ancestor'):
            domain.checked_path(child)

    def test_repeated_inventory_rejects_new_hardlink(self):
        self.assertIn('sample', package_identity.file_map(self.root))
        os.link(self.leaf, self.root / 'second-name')
        with self.assertRaisesRegex(ValueError, 'Unsafe package object'):
            package_identity.file_map(self.root)
