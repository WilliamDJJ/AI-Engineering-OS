"""Keep package member ordering compatible with ordered acquisition plans."""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bridge.mac_local import health
from bridge.mac_local import package_identity
from bridge.mac_local import verification_acquisition as acquisition


class PackageInventoryOrder(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.names = ["a/q", "a-zero", "d/inner/file", "d.txt", "plain"]
        for name in reversed(self.names):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_bytes(name.encode())
            path.chmod(0o600)
        self.expected = {name: hashlib.sha256(name.encode()).hexdigest()
                         for name in self.names}

    def test_hash_order_uses_components(self):
        observed = []
        original = health.hash_file

        def record(path):
            observed.append(path.relative_to(self.root).as_posix())
            return original(path)

        with patch.object(health, "hash_file", record):
            result = package_identity.file_map(self.root)
        self.assertEqual(list(result), self.names)
        self.assertEqual(result, self.expected)
        self.assertEqual(observed, self.names)

    def test_acquisition_consumes_the_same_order(self):
        requests = [acquisition.request(self.root / name, "package") for name in self.names]
        with health.budget(seconds=3):
            with acquisition.segment(requests, attempt="package-member-order") as current:
                result = package_identity.file_map(self.root, acquisition=current)
        self.assertEqual(list(result), self.names)
        self.assertEqual(result, self.expected)
        self.assertEqual(current.metrics["logical_consumes"], len(requests))
        self.assertEqual(current.metrics["physical_reads"], len(requests))

    def test_same_inode_size_and_mtime_still_rehashes_bytes(self):
        path = self.root / "plain"
        before = path.stat()
        self.assertEqual(package_identity.file_map(self.root), self.expected)
        path.write_bytes(b"other")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        after = path.stat()
        self.assertEqual((after.st_ino, after.st_size, after.st_mtime_ns),
                         (before.st_ino, before.st_size, before.st_mtime_ns))
        changed = dict(self.expected, plain=hashlib.sha256(b"other").hexdigest())
        self.assertEqual(package_identity.file_map(self.root), changed)
