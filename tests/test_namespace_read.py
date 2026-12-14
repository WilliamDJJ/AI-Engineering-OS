"""Actual installed recovery namespace lifetimes; finite filesystem fault seams."""
import hashlib,json,os,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import maintenance_recovery as R,fs_identity as F
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.health import budget,HealthFailure
from bridge.mac_local.local import Rejected

@unittest.skipUnless(sys.platform=='darwin','Mac opened-object contract')
class NamespaceReads(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.root=Path(self.tmp.name).resolve()/'native';self.root.mkdir(mode=0o700)
  for d in ('control','submissions','evolution','containment'):(self.root/d).mkdir(mode=0o700)
  self.a=self.root/'control/a.json';self.a.write_bytes(b'{"a":1}')
  self.b=self.root/'control/b.json';self.b.write_bytes(b'{"b":2}')
  self.tree=OwnedTree(self.root)
 def call(self):
  with budget(seconds=15):return R.command_inventory(self.tree)
 def test_stable_complete_reads_and_closes_before_return(self):
  metrics=[];close=F._NamespaceRead.close
  def closed(a,*args):
   value=close(a,*args)
   if a.closed:metrics.append(dict(a.metrics))
   return value
  with patch.object(F._NamespaceRead,'close',closed):result=self.call()
  self.assertEqual(result,{str(p.relative_to(self.root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.a,self.b)})
  self.assertEqual(metrics[-1]['content_reads'],4)
  self.assertLess(metrics[-1]['closure_seconds'],2)
  self.assertLessEqual(metrics[-1]['max_directory_fds'],64)
  self.assertEqual(metrics[-1]['max_leaf_fds'],1)
  self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_each_callback_replacement_content_membership_and_absence(self):
  # Each subcase is its own fresh fixture. Three callbacks: two leaves + final.
  actions=('add','delete','rename','same_bytes','content','directory','symlink','hardlink','permissions','absence')
  for call in (1,2,3):
   for action in actions:
    with self.subTest(callback=call,action=action):
     tmp=tempfile.TemporaryDirectory();root=Path(tmp.name).resolve()/'native';root.mkdir();folder=root/'control';folder.mkdir();a=folder/'a';a.write_bytes(b'a');(folder/'b').write_bytes(b'b');tree=OwnedTree(root);n=[0];poll=R.poll
     def callback():
      n[0]+=1
      if n[0]==call:
       if action=='add':(folder/'extra').write_bytes(b'new')
       elif action=='delete':a.unlink()
       elif action=='rename':a.rename(folder/'renamed')
       elif action=='same_bytes':a.rename(root/'retained');a.write_bytes(b'a')
       elif action=='content':a.write_bytes(b'changed')
       elif action=='directory':folder.rename(root/'old');folder.mkdir();(folder/'a').write_bytes(b'a');(folder/'b').write_bytes(b'b')
       elif action=='symlink':a.unlink();a.symlink_to(folder/'b')
       elif action=='hardlink':os.link(a,root/'second-link')
       elif action=='permissions':folder.chmod(0o777)
       elif action=='absence':(root/'containment').mkdir()
      poll()
     try:
      with patch.object(R,'poll',callback),budget(seconds=15),self.assertRaises((Rejected,OSError)):R.command_inventory(tree)
      self.assertIsNone(F._NAMESPACE_ACTIVE.get())
     finally:tmp.cleanup()
 def test_alias_nested_scope_and_unknown_callback_fallback(self):
  with budget(seconds=15):
   acquisition=R._namespace_acquisition(self.tree)
   try:
    with self.assertRaisesRegex(Rejected,'Nested'):R.command_inventory(self.tree)
   finally:acquisition.close()
  with budget(seconds=15) as active:
   active.poll=lambda:None
   self.assertIsNone(R._namespace_acquisition(self.tree))
  self.a.rename(self.a.with_name('A.json'))
  # Alias to an explicitly selected namespace root, case-insensitive APFS.
  (self.root/'control').rename(self.root/'CONTROL')
  with self.assertRaises(Rejected):self.call()
 def test_final_callback_failure_and_inherited_deadline(self):
  n=[0];poll=R.poll
  def fail():
   n[0]+=1
   if n[0]==3:raise RuntimeError('FINAL_CALLBACK_PRIMARY')
   poll()
  with patch.object(R,'poll',fail),self.assertRaisesRegex(RuntimeError,'FINAL_CALLBACK_PRIMARY'):self.call()
  with self.assertRaises(HealthFailure),budget(seconds=0):R.command_inventory(self.tree)
  original=F._NamespaceRead._read
  def expire(a,path):
   if a.limit is not None:a.limit=time.monotonic()-1
   return original(a,path)
  with patch.object(F._NamespaceRead,'_read',expire),self.assertRaisesRegex(HealthFailure,'NAMESPACE_CLOSURE_TIMEOUT'):self.call()
  self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_primary_and_close_failure_attempt_all_owned_descriptors(self):
  realopen=os.open;realclose=os.close;opened=[];closed=[];withheld=[]
  def op(*args,**kwargs):fd=realopen(*args,**kwargs);opened.append(fd);return fd
  def close(fd):
   closed.append(fd)
   if not withheld:withheld.append(fd);raise OSError('FINITE_NAMESPACE_CLOSE')
   return realclose(fd)
  try:
   with patch.object(F.os,'open',op),patch.object(F.os,'close',close),patch.object(F.os,'read',side_effect=RuntimeError('READ_PRIMARY')):
    with self.assertRaisesRegex(RuntimeError,'READ_PRIMARY') as caught:self.call()
   self.assertIn('NAMESPACE_LEAF_CLOSE',str(caught.exception.__notes__))
   self.assertEqual(sorted(opened),sorted(closed));self.assertIsNone(F._NAMESPACE_ACTIVE.get())
  finally:
   for fd in withheld:realclose(fd)
 def test_open_identity_size_and_resource_bounds(self):
  with patch.object(F._NamespaceRead,'MAX_ENTRIES',1),self.assertRaisesRegex(Rejected,'entry bound'):self.call()
  with patch.object(F._NamespaceRead,'MAX_DIRS',1),self.assertRaisesRegex(Rejected,'locator bound'):self.call()
  with patch.object(F._NamespaceRead,'MAX_METADATA',1),self.assertRaisesRegex(Rejected,'metadata bound'):self.call()
  with patch.object(F._NamespaceRead,'MAX_FILES',1),self.assertRaisesRegex(Rejected,'inventory bound'):self.call()
  self.a.write_bytes(b'x'*1048577)
  with self.assertRaisesRegex(Rejected,'bounded file'):self.call()
  self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_second_ingress_scan_finalizes_after_reference_poll(self):
  import uuid
  annex={'root':str(self.root),'operation_id':str(uuid.uuid4()),'domain_id':str(uuid.uuid4()),'generation':1}
  ledger={**annex,'schema':1,'routes':list(R.ORDINARY_ROUTES),'authorized_legacy_callers':[],'coordinator_commands':[],'exclusion_protocol':'SOLE_COORDINATOR_ACCOUNTED_COMMANDS_AND_MEMBER_DIRECT_LEGACY_SUSPENSION','domain_commands':self.call()}
  path=self.root.parent/'ingress.json';path.write_bytes(R.canonical_json_bytes(ledger))
  annex.update(ingress={'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()},objects={str(path):F.persistent(path)})
  with budget(seconds=15):self.assertEqual(R.check_ingress(annex)['command_files'],2)
  original=R.reference;n=[0]
  def reference(*args,**kw):
   raw=original(*args,**kw);n[0]+=1
   if n[0]==2:self.a.write_bytes(b'changed after original post-reference poll')
   return raw
  with patch.object(R,'reference',reference),budget(seconds=15),self.assertRaisesRegex(Rejected,'changed after callback'):R.check_ingress(annex)
  self.assertEqual(n[0],2);self.assertIsNone(F._NAMESPACE_ACTIVE.get())

class NamespaceRunner(unittest.TestCase):
 def test_actual_runner_held_scope_status_write_and_failure(self):
  import test_recovery_dispatch_reentry as fixture
  f=fixture.RecoveryDispatch('test_actual_pending_runner_dependency_success_without_core');f.setUp();self.addCleanup(f.doCleanups)
  acquisition=[];init=F._NamespaceRead.__init__;close=F._NamespaceRead.close
  def observe(a,*args,**kw):init(a,*args,**kw);acquisition.append(a)
  with budget(seconds=15,session=f.runner.health),f.m.locked():
   f.runner.health.last_pulse=0
   with patch.object(F._NamespaceRead,'__init__',observe):result=R.command_inventory(f.tree)
   self.assertTrue(result);self.assertTrue(acquisition[-1].closed)
   self.assertTrue(f.tree.path('runner-status.json').is_file())
   self.assertIsNone(F._NAMESPACE_ACTIVE.get())
   actual=f.f.domain.tree.write
   def fail(name,*args,**kw):
    if name=='runner-status.json':raise OSError('STATUS_WRITE_PRIMARY')
    return actual(name,*args,**kw)
   f.runner.health.last_pulse=0
   with patch.object(f.f.domain.tree,'write',fail),self.assertRaisesRegex(OSError,'STATUS_WRITE_PRIMARY'):R.command_inventory(f.tree)
  f.unchanged()
