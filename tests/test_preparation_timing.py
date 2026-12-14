"""Containment and complete-inventory controls; no application effects."""
import hashlib,json,os,tempfile,time,unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import health as H,package_identity as P,installation as I

class TimingContainment(unittest.TestCase):
    def setUp(self):
        # Pure scope-adversarial cases get disjoint Budget objects, no authority.
        self.token=H.CURRENT.set(None)
        self.addCleanup(lambda:H.CURRENT.reset(self.token))
    @contextmanager
    def corrupt_owner(self):
        owner=H.Budget(seconds=2);token=H.CURRENT.set(owner)
        try:
            yield owner
            with self.assertRaises(H.HealthFailure):owner.poll()
        finally:H.CURRENT.reset(token)
    def test_same_owner_nested_and_exact_restore(self):
        with H.budget(seconds=2) as owner:
            end=owner.deadline
            with H.tighten_deadline(time.monotonic()+1):
                first=owner.deadline
                with H.tighten_deadline(time.monotonic()+.5):
                    self.assertIs(H.CURRENT.get(),owner);self.assertLess(owner.deadline,first)
                self.assertEqual(owner.deadline,first)
            self.assertEqual(owner.deadline,end)
    def test_exception_restores_exact_parent(self):
        with H.budget(seconds=2) as owner:
            end=owner.deadline
            with self.assertRaisesRegex(ValueError,'primary'):
                with H.tighten_deadline(time.monotonic()+1):raise ValueError('primary')
            self.assertEqual(owner.deadline,end)
    def test_expired_phase_rejects_before_yield(self):
        with H.budget(seconds=2) as owner:
            end=owner.deadline;entered=False
            with self.assertRaises(H.HealthFailure):
                with H.tighten_deadline(time.monotonic()-1):entered=True
            self.assertFalse(entered);self.assertEqual(owner.deadline,end)
    def test_replaced_budget_is_not_restored(self):
        with self.corrupt_owner() as owner:
            end=owner.deadline;token=None
            try:
                with self.assertRaisesRegex(H.HealthFailure,'DEADLINE_SCOPE_CHANGED'):
                    with H.tighten_deadline(time.monotonic()+1):token=H.CURRENT.set(H.Budget(seconds=10))
            finally:
                if token:H.CURRENT.reset(token)
            self.assertLess(owner.deadline,end)
    def test_changed_limit_cannot_extend(self):
        with self.corrupt_owner() as owner:
            with self.assertRaisesRegex(H.HealthFailure,'DEADLINE_SCOPE_CHANGED'):
                with H.tighten_deadline(time.monotonic()+1):owner.deadline-=.1
    def test_out_of_order_lifetime_fails_closed(self):
        with self.corrupt_owner() as owner:
            a=H.tighten_deadline(time.monotonic()+1);a.__enter__()
            b=H.tighten_deadline(time.monotonic()+.5);b.__enter__()
            with self.assertRaisesRegex(H.HealthFailure,'DEADLINE_SCOPE_CHANGED'):a.__exit__(None,None,None)
            with self.assertRaises(H.HealthFailure):b.__exit__(None,None,None)
    def test_full_hash_and_inventory_match_reference(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'one.py').write_bytes(b'a'*2097155);(root/'nested').mkdir();(root/'nested/two.txt').write_bytes(b'b')
            expected={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
            with H.budget(seconds=5):self.assertEqual(P.file_map(root),expected)
    def test_link_and_missing_changed_extra_members(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'mac_local').mkdir();p=root/'a.py';p.write_bytes(b'a');manifest=root/'mac_local/package-files.json'
            manifest.write_text(json.dumps(P.file_map(root)))
            P.verify_artifact(root)
            p.write_bytes(b'b')
            with self.assertRaises(ValueError):P.verify_artifact(root)
            p.unlink()
            with self.assertRaises(ValueError):P.verify_artifact(root)
            p.write_bytes(b'a');(root/'extra.py').write_bytes(b'x')
            with self.assertRaises(ValueError):P.verify_artifact(root)
            (root/'alias.py').symlink_to(p)
            with self.assertRaises(ValueError):P.file_map(root)
    def test_real_deadline_observed_between_hash_chunks(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'large';p.write_bytes(b'a'*3145728);real=p.open;reads=[]
            class Slow:
                def __init__(self):self.f=real('rb')
                def __enter__(self):return self
                def __exit__(self,*args):self.f.close()
                def read(self,n):reads.append(n);time.sleep(.025);return self.f.read(n)
            with H.budget(seconds=2):
                with patch.object(Path,'open',lambda *_a,**_k:Slow()):
                    with self.assertRaises(H.HealthFailure):
                        with H.tighten_deadline(time.monotonic()+.01):H.hash_file(p)
            self.assertEqual(len(reads),1)
    def test_chunk_failure_propagates_and_closes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'large';p.write_bytes(b'a');real=p.open;held=[]
            class Broken:
                def __init__(self):self.f=real('rb');held.append(self.f)
                def __enter__(self):return self
                def __exit__(self,*args):self.f.close()
                def read(self,n):raise OSError('read-failed')
            with patch.object(Path,'open',lambda *_a,**_k:Broken()):
                with self.assertRaisesRegex(OSError,'read-failed'):H.hash_file(p)
            self.assertTrue(held[0].closed)
    def test_deadline_probe_does_not_invoke_callback(self):
        class Session:
            def guard(self):raise AssertionError('callback')
        owner=H.Budget(seconds=2,session=Session());token=H.CURRENT.set(owner)
        try:H.deadline_poll()
        finally:H.CURRENT.reset(token)
