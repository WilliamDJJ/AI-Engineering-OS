"""Offline source-release regressions using only synthetic archive metadata."""
import contextlib
import gzip
import importlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import tomllib
import unittest
from unittest import mock

from tools.verify_release import unpack


def tar_bytes(*members, global_pax=None):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.PAX_FORMAT,
                      pax_headers=global_pax) as archive:
        for member in members:
            archive.addfile(member, io.BytesIO(b'x' * member.size))
    return raw.getvalue()


def gzip_bytes(payload, filename=''):
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode='wb', filename=filename, mtime=1) as stream:
        stream.write(payload)
    return raw.getvalue()


class ReleaseTarMetadata(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.destination = self.root / 'extracted'

    def reject_before_extract(self, raw, suffix='.tar'):
        path = self.root / ('sample' + suffix)
        path.write_bytes(raw)
        with self.assertRaises(ValueError):
            unpack(path, self.destination)
        self.assertFalse(self.destination.exists())

    def test_ordinary_fields_on_files_and_directories(self):
        for kind in (tarfile.REGTYPE, tarfile.DIRTYPE):
            for key, value in (('uid', 123), ('gid', 456),
                               ('uname', 'fixture-owner'), ('gname', 'fixture-group')):
                with self.subTest(kind=kind, key=key):
                    member = tarfile.TarInfo('root/later')
                    member.type = kind
                    setattr(member, key, value)
                    self.reject_before_extract(tar_bytes(tarfile.TarInfo('root/early'), member))

    def test_pax_overrides_and_unapproved_extension_fields(self):
        for key, value in (('uid', '123'), ('gid', '456'), ('uname', 'fixture-owner'),
                           ('gname', 'fixture-group'), ('SCHILY.xattr.user.test', 'fixture'),
                           ('linkpath', '/synthetic/target'), ('path', '/synthetic/absolute')):
            with self.subTest(key=key):
                member = tarfile.TarInfo('root/dir')
                member.type = tarfile.DIRTYPE
                member.pax_headers = {key: value}
                self.reject_before_extract(tar_bytes(member))
        self.reject_before_extract(tar_bytes(tarfile.TarInfo('root/item'),
                                             global_pax={'comment': 'synthetic comment'}))

    def test_pax_can_mask_unsafe_ordinary_owner_and_path(self):
        member = tarfile.TarInfo('/synthetic/base-name')
        member.uid = 123
        member.uname = 'fixture-owner'
        member.pax_headers = {'uid': '0', 'uname': '', 'path': 'root/safe-name'}
        raw = tar_bytes(member)
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            visible, = archive.getmembers()
            self.assertEqual((visible.uid, visible.uname, visible.name), (0, '', 'root/safe-name'))
        self.reject_before_extract(raw)

    def test_extension_header_ownership_hidden_by_logical_reader(self):
        member = tarfile.TarInfo('root/' + 'a' * 110)
        raw = bytearray(tar_bytes(member))
        block = tarfile.BLOCKSIZE
        extension = tarfile.TarInfo.frombuf(raw[:block], 'utf-8', 'strict')
        self.assertEqual(extension.type, tarfile.XHDTYPE)
        extension.uname = 'fixture-owner'
        raw[:block] = extension.tobuf(tarfile.USTAR_FORMAT)
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            self.assertEqual(archive.getmembers()[0].uname, '')
        self.reject_before_extract(raw)

    def test_pax_path_cannot_conceal_another_ordinary_path(self):
        member = tarfile.TarInfo('synthetic/unrelated')
        member.pax_headers = {'path': 'root/' + 'a' * 110}
        self.reject_before_extract(tar_bytes(member))

    def test_gzip_filenames_and_later_members_are_rejected(self):
        payload = tar_bytes(tarfile.TarInfo('root/item'))
        self.reject_before_extract(gzip_bytes(payload, 'fixture-name'), '.tar.gz')
        self.reject_before_extract(gzip_bytes(payload) + gzip_bytes(b'', 'fixture-name'), '.tar.gz')

    def test_regular_file_cannot_also_be_a_parent_directory(self):
        self.reject_before_extract(tar_bytes(tarfile.TarInfo('root/file/child'),
                                             tarfile.TarInfo('root/file')))

    def test_valid_files_directories_and_required_pax_path(self):
        directory = tarfile.TarInfo('root')
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o750
        ordinary = tarfile.TarInfo('root/item')
        ordinary.size = 2
        extended = tarfile.TarInfo('root/' + 'é' * 60)
        extended.size = 3
        archive = self.root / 'control.tar.gz'
        archive.write_bytes(gzip_bytes(tar_bytes(directory, ordinary, extended)))
        unpack(archive, self.destination)
        self.assertEqual((self.destination / ordinary.name).read_bytes(), b'xx')
        self.assertEqual((self.destination / extended.name).read_bytes(), b'xxx')

    def test_writer_preserves_mode_and_bytes_across_source_mtime_changes(self):
        from tools.release_sdist import RELEASE_EPOCH, write_release_tar
        tree = self.root / 'inputs'
        tree.mkdir()
        tree.chmod(0o750)
        payload = tree / 'sample'
        payload.write_bytes(b'sample data')
        payload.chmod(0o751)
        results = []
        for index, mtime in enumerate((1000000000, 1700000000)):
            os.utime(payload, (mtime, mtime))
            os.utime(tree, (mtime, mtime))
            result = self.root / f'sample-{index}.tar.gz'
            write_release_tar(result, tree, 'example', [Path('sample'), Path('.')])
            results.append(result.read_bytes())
        self.assertEqual(results[0], results[1])
        self.assertEqual(int.from_bytes(results[0][4:8], 'little'), RELEASE_EPOCH)
        with tarfile.open(fileobj=io.BytesIO(results[0])) as archive:
            members = archive.getmembers()
            self.assertEqual([(m.name, m.mode) for m in members],
                             [('example', 0o750), ('example/sample', 0o751)])
            self.assertTrue(all((m.uid, m.gid, m.uname, m.gname, m.pax_headers)
                                == (0, 0, '', '', {}) for m in members))
            self.assertEqual(archive.extractfile(members[1]).read(), b'sample data')

    def test_configured_pep517_sdist_hook(self):
        project = Path(__file__).resolve().parents[1]
        config = tomllib.loads((project / 'pyproject.toml').read_text())
        system = config['build-system']
        command = config['tool']['setuptools']['cmdclass']['sdist']
        hook = Path(*command.rsplit('.', 1)[0].split('.')).with_suffix('.py')
        fixture = self.root / 'project'
        (fixture / hook.parent).mkdir(parents=True)
        shutil.copy(project / hook, fixture / hook)
        (fixture / 'sample.py').write_text('value = 1\n')
        for name in ('README.md', 'LICENSE', 'NOTICE'):
            (fixture / name).write_text('Synthetic fixture\n')
        (fixture / 'MANIFEST.in').write_text(f'include {hook.as_posix()} LICENSE NOTICE\n')
        (fixture / 'pyproject.toml').write_text(
            f'[build-system]\nrequires = {json.dumps(system["requires"])}\n'
            f'build-backend = {json.dumps(system["build-backend"])}\n'
            '[project]\nname = "archive-fixture"\nversion = "0.0.1"\n'
            '[tool.setuptools]\npy-modules = ["sample"]\n'
            f'[tool.setuptools.cmdclass]\nsdist = {json.dumps(command)}\n')
        backend = importlib.import_module(system['build-backend'])
        archives = []
        for index, mask in enumerate((0o022, 0o077)):
            checkout = self.root / f'checkout-{index}'
            shutil.copytree(fixture, checkout)
            stamp = 1000000000 + index * 100000000
            os.utime(checkout / 'sample.py', (stamp, stamp))
            dist = self.root / f'dist-{index}'
            previous_mask = os.umask(mask)
            try:
                with contextlib.chdir(checkout), mock.patch.object(sys, 'argv', sys.argv[:1]):
                    filename = backend.build_sdist(str(dist))
            finally:
                os.umask(previous_mask)
            archives.append(dist / filename)
        self.assertEqual(archives[0].read_bytes(), archives[1].read_bytes())
        unpack(archives[0], self.destination)
        source, = self.destination.iterdir()
        self.assertEqual((source / 'sample.py').read_bytes(), (fixture / 'sample.py').read_bytes())
        for name in ('LICENSE', 'NOTICE', hook, 'PKG-INFO'):
            self.assertTrue((source / name).is_file())


if __name__ == '__main__':
    unittest.main()
