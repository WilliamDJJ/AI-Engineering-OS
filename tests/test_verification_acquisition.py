"""Finite isolated file correctness, no operational subjects or provider calls."""
from pathlib import Path
import sys,os,json,hashlib,tempfile,unittest,threading,time,copy
from unittest.mock import patch
W=Path(os.environ['AIEB_TEST_ROOT']);W.mkdir(parents=True,exist_ok=True)
from bridge.mac_local import verification_acquisition as A,fs_identity as F
from bridge.mac_local.health import CURRENT,Budget,HealthFailure
from bridge.mac_local.local import Rejected

class Cases(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='acquisition-',dir=W);self.root=Path(self.tmp.name);self.p=self.root/'input';self.p.write_bytes(b'abc')
  self.b=Budget(seconds=15)
  if CURRENT.get() is not None:self.b.deadline=min(self.b.deadline,CURRENT.get().deadline)
  self.token=CURRENT.set(self.b)
 def tearDown(self):CURRENT.reset(self.token);self.tmp.cleanup()
 def req(self,p=None,role='current',**kw):return A.request(p or self.p,role,**kw)
 def consume(self,a,p=None,role='current',**kw):return A.read(a,p or self.p,role,**kw)
 def seg(self,requests):return A.segment(requests,attempt='isolated-correctness')
 def test_same_path_roles(self):
  with self.seg([self.req(),self.req(role='reader',raw=True)]) as a:
   self.assertEqual(self.consume(a),hashlib.sha256(b'abc').hexdigest())
   self.assertEqual(self.consume(a,role='reader',raw=True),b'abc')
  self.assertEqual(a.metrics['physical_reads'],1);self.assertEqual(a.metrics['shared_reads'],1)
 def test_equal_bytes_other_root(self):
  other=self.root/'other';other.mkdir();q=other/'input';q.write_bytes(b'abc')
  with self.seg([self.req(),self.req(q,'target')]) as a:
   self.assertEqual(self.consume(a),self.consume(a,q,'target'))
  self.assertEqual(a.metrics['physical_reads'],2)
 def test_role_order(self):
  with self.assertRaisesRegex(Rejected,'ROLE_ORDER'):
   with self.seg([self.req()]) as a:self.consume(a,role='target')
 def test_expected_digest(self):
  with self.assertRaisesRegex(Rejected,'ROLE_DIGEST'):
   with self.seg([self.req(expected_digest='0'*64)]) as a:self.consume(a)
 def test_expected_object(self):
  expected=F.persistent(self.p);expected['file_id']+=1
  with self.assertRaisesRegex(Rejected,'ROLE_OBJECT'):
   with self.seg([self.req(expected_object=expected)]) as a:self.consume(a)
 def test_empty_and_multichunk(self):
  for raw in [b'',b'x'*700000]:
   self.p.write_bytes(raw)
   with self.seg([self.req(raw=True)]) as a:self.assertEqual(self.consume(a,raw=True),raw)
 def test_raw_and_member_bounds(self):
  with self.assertRaisesRegex(Rejected,'FILE_BOUND'):self.seg([self.req(raw=True,limit=A.Acquisition.MAX_RAW+1)])
  with self.assertRaisesRegex(Rejected,'MEMBER_BOUND'):self.seg([])
  with self.assertRaisesRegex(Rejected,'PLANNED_FILE_BOUND'):self.seg([self.req(limit=2)])
 def test_large_stream(self):
  self.p.write_bytes(b'x'*(2*1024*1024+1))
  with self.seg([self.req()]) as a:self.assertEqual(self.consume(a),hashlib.sha256(self.p.read_bytes()).hexdigest())
  self.assertEqual(a.metrics['bytes'],2*1024*1024+1)
 def test_replaced_equal_bytes(self):
  with self.assertRaises(Rejected):
   with self.seg([self.req(),self.req(role='reader')]) as a:
    self.consume(a);q=self.root/'new';q.write_bytes(b'abc');os.replace(q,self.p);self.consume(a,role='reader')
 def test_final_namespace(self):
  with self.assertRaises(Rejected):
   with self.seg([self.req()]) as a:self.consume(a);(self.root/'added').write_text('x')
 def test_metadata(self):
  with self.assertRaises(Rejected):
   with self.seg([self.req(),self.req(role='reader')]) as a:
    self.consume(a);os.chmod(self.p,0o400);self.consume(a,role='reader')
 def test_symlink_hardlink(self):
  q=self.root/'alias';q.symlink_to(self.p)
  with self.assertRaises(Rejected):self.seg([self.req(q)])
  q.unlink();os.link(self.p,q)
  with self.assertRaises(Rejected):self.seg([self.req()])
 def test_budget_identity(self):
  with self.assertRaisesRegex(Rejected,'OWNER_CHANGED'):
   with self.seg([self.req()]) as a:
    t=CURRENT.set(Budget(seconds=15))
    try:self.consume(a)
    finally:CURRENT.reset(t)
 def test_widened_end(self):
  with self.assertRaisesRegex(Rejected,'OWNER_CHANGED'):
   with self.seg([self.req()]) as a:self.b.deadline+=1;self.consume(a)
 def test_backend_identity(self):
  with self.assertRaisesRegex(Rejected,'OWNER_CHANGED'):
   with self.seg([self.req()]) as a:a.identity_backend=object();self.consume(a)
 def test_pid_thread(self):
  with self.seg([self.req()]) as a:
   with patch.object(os,'getpid',return_value=a.pid+1):
    with self.assertRaises(Rejected):self.consume(a)
   errors=[]
   def run():
    try:self.consume(a)
    except BaseException as e:errors.append(e)
   t=threading.Thread(target=run);t.start();t.join();self.assertEqual(len(errors),1)
   self.consume(a)
 def test_closed_and_copy(self):
  with self.seg([self.req()]) as a:
   with self.assertRaises(Rejected):self.consume(copy.copy(a))
   self.consume(a)
  with self.assertRaises(Rejected):self.consume(a)
 def test_nested_segment(self):
  with self.seg([self.req()]) as a:
   with self.assertRaisesRegex(Rejected,'REENTRY'):
    with self.seg([self.req()]):pass
   self.consume(a)
 def test_expired_exit(self):
  with self.assertRaises(HealthFailure):
   with self.seg([self.req()]) as a:self.consume(a);self.b.deadline=time.monotonic()-1
  self.assertFalse(a.leaf_fds);self.assertTrue(a.closed)
 def test_unsupported_session(self):
  self.b.session=object();self.assertFalse(A.Acquisition.supported())
  with self.assertRaises(Rejected):self.seg([self.req()])
 def test_deferred_hash_then_read(self):
  real=os.read
  with self.assertRaisesRegex(OSError,'read-primary'):
   with self.seg([self.req(deferred_hash=True)]) as a:
    with patch.object(A.hashlib,'sha256',side_effect=ValueError('hash-secondary')),patch.object(os,'read',side_effect=OSError('read-primary')):self.consume(a)
  self.assertFalse(a.leaf_fds)
 def test_deferred_hash_exit(self):
  with self.assertRaisesRegex(ValueError,'hash-primary'):
   with self.seg([self.req(deferred_hash=True)]) as a:
    with patch.object(A.hashlib,'sha256',side_effect=ValueError('hash-primary')):self.consume(a)
 def test_read_error_cleanup(self):
  with self.assertRaisesRegex(OSError,'read-primary'):
   with self.seg([self.req()]) as a:
    with patch.object(os,'read',side_effect=OSError('read-primary')):self.consume(a)
  self.assertTrue(a.closed);self.assertFalse(a.leaf_fds)
 def test_partial_open_cleanup(self):
  real=os.open;calls=[]
  def op(*args,**kw):
   if len(calls)==3:raise OSError('partial-open')
   fd=real(*args,**kw);calls.append(fd);return fd
  with self.assertRaisesRegex(OSError,'partial-open'):
   with patch.object(os,'open',side_effect=op):
    with self.seg([self.req()]) as a:self.consume(a)
  for fd in calls:
   with self.assertRaises(OSError):os.fstat(fd)

if __name__=='__main__':
 result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Cases))
 raise SystemExit(0 if result.wasSuccessful() else 1)
