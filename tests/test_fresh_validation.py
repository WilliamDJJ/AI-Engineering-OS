"""Fresh package/namespace semantics; isolated synthetic files, no native calls.

Run with the installed environment's Python: python tests/test_fresh_validation.py.
"""
import errno,hashlib,io,json,os,stat,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import package_identity as P,domain as D,health as H

class FreshValidation(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.file=self.root/'one.py';self.file.write_bytes(b'one')
    def manifest(self):
        (self.root/'mac_local').mkdir(exist_ok=True)
        (self.root/'mac_local/package-files.json').write_text(json.dumps(P.file_map(self.root)))
    def test_complete_nested_closure_and_exact_exclusions(self):
        (self.root/'nested').mkdir();(self.root/'nested/two').write_bytes(b'two')
        for name in ('tests','vendor','__pycache__'):
            (self.root/name).mkdir();(self.root/name/'unread').symlink_to(self.root/'absent')
        (self.root/'tests_extra').write_bytes(b'included')
        expected={'one.py':hashlib.sha256(b'one').hexdigest(),'nested/two':hashlib.sha256(b'two').hexdigest(),'tests_extra':hashlib.sha256(b'included').hexdigest()}
        self.assertEqual(P.file_map(self.root),expected)
    def test_same_object_same_bytes_then_changed_bytes(self):
        self.manifest();before=self.file.stat().st_ino
        self.file.write_bytes(b'one');P.verify_artifact(self.root)
        self.file.write_bytes(b'two');self.assertEqual(before,self.file.stat().st_ino)
        with self.assertRaisesRegex(ValueError,'closure'):P.verify_artifact(self.root)
    def test_missing_and_extra_members(self):
        self.manifest();self.file.unlink()
        with self.assertRaisesRegex(ValueError,'closure'):P.verify_artifact(self.root)
        self.file.write_bytes(b'one');(self.root/'extra').write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError,'closure'):P.verify_artifact(self.root)
    def test_file_directory_type_changes(self):
        self.manifest();self.file.unlink();self.file.mkdir()
        with self.assertRaisesRegex(ValueError,'closure'):P.verify_artifact(self.root)
        self.file.rmdir();self.file.write_bytes(b'one')
        folder=self.root/'nested';folder.mkdir();(folder/'child').write_bytes(b'child');self.manifest()
        (folder/'child').unlink();folder.rmdir();folder.write_bytes(b'new file')
        with self.assertRaisesRegex(ValueError,'closure'):P.verify_artifact(self.root)
    def test_included_symlink_broken_link_directory_alias(self):
        for target in (self.file,self.root/'missing',self.root):
            alias=self.root/'alias';alias.symlink_to(target)
            with self.assertRaisesRegex(ValueError,'Unsafe package object'):P.file_map(self.root)
            alias.unlink()
    def test_hardlink_and_special_file(self):
        alias=self.root/'alias';os.link(self.file,alias)
        with self.assertRaisesRegex(ValueError,'Unsafe package object'):P.file_map(self.root)
        alias.unlink();os.mkfifo(alias)
        with self.assertRaisesRegex(ValueError,'Unsafe package object'):P.file_map(self.root)
    def test_enumeration_and_directory_handles_close_on_error(self):
        original=os.scandir;opened=[];closed=[];fdclose=os.close
        class Enumeration:
            def __init__(self,fd):self.it=original(fd);self.fd=fd;opened.append(self)
            def __enter__(self):return self
            def close(self):self.it.close();self.closed=True
            def __iter__(self):return self
            def __next__(self):raise PermissionError('included enumeration')
        def close(fd):closed.append(fd);return fdclose(fd)
        with patch.object(P.os,'scandir',Enumeration),patch.object(P.os,'close',close):
            with self.assertRaisesRegex(PermissionError,'included enumeration'):P.file_map(self.root)
        self.assertTrue(opened[0].closed);self.assertEqual(closed,[opened[0].fd])
    def test_enumeration_handles_close_on_success(self):
        original=os.scandir;opened=[];closed=[];fdclose=os.close
        class Enumeration:
            def __init__(self,fd):self.it=original(fd);self.fd=fd;opened.append(self)
            def __iter__(self):return self.it
            def close(self):self.it.close();self.closed=True
        def close(fd):closed.append(fd);return fdclose(fd)
        with patch.object(P.os,'scandir',Enumeration),patch.object(P.os,'close',close):P.file_map(self.root)
        self.assertTrue(all(x.closed for x in opened));self.assertEqual(closed,[x.fd for x in opened])
    def test_primary_enumeration_error_retained_on_close_failure(self):
        original=os.close
        def close(fd):original(fd);raise OSError('injected after close')
        with patch.object(P.os,'scandir',side_effect=PermissionError('primary enumeration')),patch.object(P.os,'close',close):
            with self.assertRaisesRegex(PermissionError,'primary enumeration') as caught:P.file_map(self.root)
        self.assertIn('injected after close',caught.exception.__notes__[0])
    def test_no_follow_at_directory_open(self):
        alias=self.root/'alias';alias.symlink_to(self.root)
        with self.assertRaises(OSError):P.file_map(alias)
    def test_directory_candidate_is_not_dropped_after_enumeration(self):
        folder=self.root/'nested';folder.mkdir();real=os.scandir
        class Enumeration:
            def __init__(self,fd):self.it=real(fd)
            def __iter__(self):return self.it
            def close(self):
                self.it.close()
                if folder.is_dir():folder.rmdir();folder.write_bytes(b'changed type')
        with patch.object(P.os,'scandir',Enumeration):
            with self.assertRaises(NotADirectoryError):P.file_map(self.root)
    def test_path_missing_intermediate_and_required_final(self):
        target=self.root/'missing/leaf'
        self.assertEqual(D.checked_path(target,exists=False),target)
        with self.assertRaisesRegex(D.Rejected,'Required path missing'):D.checked_path(target)
    def test_path_case_unicode_alias_and_grammar(self):
        (self.root/'Case').write_bytes(b'x');(self.root/'Caf\u00e9').write_bytes(b'x')
        for name in ('case','Cafe\u0301'):
            with self.assertRaisesRegex(D.Rejected,'Case/Unicode'):D.checked_path(self.root/name,exists=False)
        for path in (Path('relative'),self.root/'../escape',self.root/'bad:name',self.root/'bad\\name'):
            with self.assertRaisesRegex(D.Rejected,'POSIX'):D.checked_path(path,exists=False)
    def test_path_symlink_and_nondirectory(self):
        alias=self.root/'alias';alias.symlink_to(self.file)
        with self.assertRaisesRegex(D.Rejected,'Symlink ancestor'):D.checked_path(alias)
        with self.assertRaisesRegex(D.Rejected,'Non-directory'):D.checked_path(self.file/'child',exists=False)
    def test_path_fresh_rejection_between_calls(self):
        D.checked_path(self.file);self.file.unlink();self.file.symlink_to(self.root/'other')
        with self.assertRaisesRegex(D.Rejected,'Symlink ancestor'):D.checked_path(self.file,exists=False)
    def test_path_lstat_permission_error_not_missing(self):
        original=Path.lstat
        def lstat(path,*a,**k):
            if path==self.file:raise PermissionError('included component')
            return original(path,*a,**k)
        with patch.object(Path,'lstat',lstat):
            with self.assertRaisesRegex(PermissionError,'included component'):D.checked_path(self.file,exists=False)
    def test_parent_inventory_error_propagates(self):
        original=os.listdir
        def listing(path):
            if Path(path)==self.root:raise OSError(errno.EIO,'parent inventory')
            return original(path)
        with patch.object(D.os,'listdir',listing):
            with self.assertRaisesRegex(OSError,'parent inventory'):D.checked_path(self.file)
    def test_cancellation_during_fresh_enumeration(self):
        original=H.deadline_poll;calls=[]
        def poll():
            calls.append(True)
            if len(calls)==3:raise H.HealthFailure('CHECK_TIMEOUT')
            original()
        with patch.object(H,'deadline_poll',poll):
            with self.assertRaisesRegex(H.HealthFailure,'CHECK_TIMEOUT'):P.file_map(self.root)
    def test_original_expired_end_stops_before_inventory(self):
        owner=H.Budget(seconds=0);token=H.CURRENT.set(owner)
        try:
            with patch.object(P.os,'scandir',side_effect=AssertionError('later inventory')):
                with self.assertRaisesRegex(H.HealthFailure,'CHECK_TIMEOUT'):P.file_map(self.root)
        finally:H.CURRENT.reset(token)

class IndependentPackageRead(unittest.TestCase):
    def setUp(self):
        self.owner = D.Domain.__new__(D.Domain)
        self.owner._source_reader = None
        self.owner.admission = None
        self.owner.document = {'source_sha256': 'accepted'}
        self.owner.store = self.owner.fd = None
        self.addCleanup(self.owner.close)

    def test_each_use_hashes_again_and_inherits_deadline(self):
        with H.budget(seconds=2) as active:
            seen = []
            def read():
                seen.append(H.CURRENT.get())
                return 'accepted' if len(seen) == 1 else 'changed'
            with patch.object(D, 'source_identity', read), patch.object(self.owner, '_check_owner') as physical:
                self.owner._check_owner_and_source()
                with self.assertRaisesRegex(D.Rejected, 'Implementation changed'):
                    self.owner._check_owner_and_source()
                self.assertEqual(physical.call_count, 2)
            self.assertEqual(seen, [active, active])
        self.owner.close()
        self.assertIsNone(self.owner._source_reader)

    def test_owner_refusal_drains_source_and_retains_both_errors(self):
        from threading import Event
        started, release = Event(), Event()
        def source():
            started.set()
            if not release.wait(2):
                raise AssertionError('owner did not complete')
            raise OSError('source read failed')
        def owner():
            try:
                self.assertTrue(started.wait(2))
                raise D.Rejected('owner failed')
            finally:
                release.set()
        with patch.object(D, 'source_identity', source), patch.object(self.owner, '_check_owner', owner):
            with self.assertRaisesRegex(D.Rejected, 'owner failed') as caught:
                self.owner._check_owner_and_source()
        self.assertEqual(str(caught.exception.package_read_errors[0]), 'source read failed')

def main():
    output=io.StringIO()
    result=unittest.TextTestRunner(stream=output,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(FreshValidation))
    print(json.dumps({'mode':'fresh_validation','PASS':result.wasSuccessful(),'cases':result.testsRun,'checks':{'all_semantic_controls':result.wasSuccessful()},'details':output.getvalue()}))
    return 0 if result.wasSuccessful() else 1
if __name__=='__main__':raise SystemExit(main())
