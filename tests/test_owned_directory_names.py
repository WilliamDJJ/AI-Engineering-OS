import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bridge.mac_local import domain
from bridge.mac_local.local import Rejected, has_name_alias, resolution_matches


class OwnedDirectoryNames(unittest.TestCase):
    def test_raw_and_text_names_have_identical_alias_decisions(self):
        for target, sibling, match in (
            ('sample', 'SAMPLE', True), ('k', 'K', True), ('ss', 'ß', True),
            ('a', 'a', False), ('file', 'file2', False), ('z', 'λ', False),
        ):
            with self.subTest(target=target, sibling=sibling):
                self.assertEqual(has_name_alias([sibling], target, target.casefold()), match)
                self.assertEqual(has_name_alias([os.fsencode(sibling)], os.fsencode(target), target.casefold()), match)
        self.assertTrue(has_name_alias(['e\u0301'], 'é', 'é'))

    def test_owned_reads_reenumerate_every_parent_in_order(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area).resolve()
            tree = domain.OwnedTree(root)
            target = root / 'file'
            expected = list(reversed(target.parents))
            captured = []
            original = os.listdir
            def listing(parent):
                captured.append(Path(os.fsdecode(parent)))
                return original(parent)
            with patch.object(os, 'listdir', listing):
                self.assertEqual(tree.path('file'), target)
                self.assertEqual(tree.path('file'), target)
            self.assertEqual(captured, expected + expected)
            target.symlink_to(root / 'other')
            with self.assertRaises(Rejected):
                tree.path('file')

    def test_resolution_observes_the_standard_posix_walk_on_every_call(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area).resolve()
            (root / 'actual').mkdir()
            (root / 'actual' / 'file').touch()
            (root / 'relative').symlink_to('actual')
            (root / 'absolute').symlink_to(root / 'actual')
            (root / 'up').symlink_to('actual/../actual')
            (root / 'broken').symlink_to('actual/absent')
            (root / 'cycle').symlink_to('cycle')
            paths = [root, root / 'actual' / 'file', root / 'absent' / 'leaf',
                     root / 'relative' / 'file', root / 'absolute' / 'file',
                     root / 'up' / 'file', root / 'broken' / 'leaf', root / 'cycle']
            def observe(fn):
                events = []
                def trace(op, call):
                    def logged(path, *args, **kwargs):
                        events.append((op, os.fspath(path)))
                        return call(path, *args, **kwargs)
                    return logged
                with patch.object(os, 'lstat', trace('lstat', os.lstat)), \
                     patch.object(os, 'stat', trace('stat', os.stat)), \
                     patch.object(os, 'readlink', trace('readlink', os.readlink)):
                    try:
                        result = fn()
                    except RuntimeError as error:
                        result = (type(error), str(error))
                return result, events
            for path in paths + paths:
                with self.subTest(path=path):
                    self.assertEqual(observe(lambda: resolution_matches(path)),
                                     observe(lambda: path.resolve() == path))
