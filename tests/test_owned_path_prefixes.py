"""Real-file regression coverage for repeated private-tree path validation."""
import os
from pathlib import Path
import tempfile
import unittest

from bridge.mac_local.domain import OwnedTree, checked_path
from bridge.mac_local.local import Rejected, Tree


class OwnedPathPrefixes(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.tree = OwnedTree(self.root)

    def test_relative_inputs_keep_their_original_protocol(self):
        class UnhashableText(str):
            __hash__ = None

        class Dot:
            __hash__ = None

            def __eq__(self, other):
                return other == "."

        class AbsoluteOperand:
            __hash__ = None

            def __fspath__(self):
                return os.fspath(self_root)

        self_root = self.root
        self.assertEqual(self.tree.path(Dot()), self.root)
        self.assertEqual(self.tree.path(UnhashableText("future")), self.root / "future")
        self.assertEqual(checked_path(AbsoluteOperand()), self.root)
        for value in ([], {}, Path("future"), None):
            with self.subTest(value=value), self.assertRaisesRegex(Rejected, "Relative POSIX"):
                self.tree.path(value)
        for value in ("", "../child", "child//leaf", "./leaf"):
            with self.subTest(value=value), self.assertRaisesRegex(Rejected, "component"):
                self.tree.path(value)

    def test_successive_reads_of_the_same_spelling(self):
        parent = self.root / "parent"
        target = parent / "leaf"
        for tree in (Tree(self.root), self.tree):
            with self.subTest(tree=type(tree).__name__):
                self.assertEqual(tree.path("parent/leaf"), target)
                parent.mkdir()
                target.touch()
                self.assertEqual(tree.path("parent/leaf"), target)
                parent.rename(self.root / "moved")
                parent.symlink_to(self.root / "moved", target_is_directory=True)
                with self.assertRaisesRegex(Rejected, "Symlink"):
                    tree.path("parent/leaf")
                parent.unlink()
                (self.root / "moved").rename(parent)
                target.unlink()
                parent.rmdir()

    def test_same_relative_name_is_bound_to_each_current_root(self):
        other = self.root / "other"
        other.mkdir()
        second = OwnedTree(other)
        for tree in (self.tree, second, self.tree):
            self.assertEqual(tree.path("leaf"), tree.root / "leaf")
        (other / "leaf").symlink_to(self.root / "leaf")
        with self.assertRaisesRegex(Rejected, "Symlink"):
            second.path("leaf")
        self.assertEqual(self.tree.path("leaf"), self.root / "leaf")

    def test_changed_root_identity_is_rechecked_after_a_cache_hit(self):
        slot = self.root / "slot"
        slot.mkdir()
        tree = OwnedTree(slot)
        self.assertEqual(tree.path("x"), slot / "x")
        slot.rename(self.root / "original")
        slot.mkdir()
        with self.assertRaisesRegex(Rejected, "Root identity changed"):
            tree.path("x")
