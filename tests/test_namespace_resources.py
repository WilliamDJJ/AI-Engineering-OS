"""Installed real descriptor retention/exhaustion and implicit-return controls."""
import errno,hashlib,json,os,resource,tempfile,time,tracemalloc,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import fs_identity as F,maintenance_recovery as R
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.health import budget,HealthFailure,CURRENT
from bridge.mac_local.local import Rejected
import test_namespace_read as namespace_fixture
class NamespaceResources(unittest.TestCase):
 setUp=namespace_fixture.NamespaceReads.setUp
 call=namespace_fixture.NamespaceReads.call
 # Inherit setup only; focused registrations select the new methods explicitly.
 def wide(self,count=80):
  for i in range(count):
   d=self.root/'submissions'/str(i);d.mkdir(mode=0o700);(d/'entry').write_bytes(str(i).encode())
 def test_eviction_reopen_equivalence_actual_peaks(self):
  self.wide();realopen=os.open;close=F._NamespaceRead.close;observed=[];peaks=[]
  def opened(*a,**kw):
   fd=realopen(*a,**kw)
   with os.scandir('/dev/fd') as it:peaks.append(sum(1 for _ in it))
   return fd
  def closed(a,*args):
   try:return close(a,*args)
   finally:observed.append(dict(a.metrics))
  tracemalloc.start()
  try:
   with patch.object(F.os,'open',opened),patch.object(F._NamespaceRead,'close',closed):got=self.call()
   current,peak=tracemalloc.get_traced_memory()
  finally:tracemalloc.stop()
  expected={str(p.relative_to(self.root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in self.root.rglob('*') if p.is_file()}
  self.assertEqual(got,expected);self.assertGreater(observed[-1]['evictions'],0);self.assertGreater(observed[-1]['reopens'],0)
  self.assertLessEqual(observed[-1]['max_directory_fds'],64);self.assertIsNone(F._NAMESPACE_ACTIVE.get())
  print(json.dumps({'method':'actual_namespace_resource_peaks','process_fd_peak_observed_at_each_open':max(peaks),'tracemalloc_current':current,'tracemalloc_peak':peak,'ru_maxrss':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'files':len(got),'metrics':observed[-1]}))
 def test_reopened_directory_and_ancestor_replacement_refuse(self):
  self.wide();n=[0];poll=R.poll
  def change():
   n[0]+=1
   if n[0]==3:
    d=self.root/'submissions/0';d.rename(self.root/'retained-zero');d.mkdir();(d/'entry').write_bytes(b'0')
   poll()
  with patch.object(R,'poll',change),self.assertRaisesRegex(Rejected,'replaced|changed'):self.call()
  self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_real_fd_reserve_and_exhaustion_close(self):
  limits=resource.getrlimit(resource.RLIMIT_NOFILE);held=[];a=None
  try:
   with os.scandir('/dev/fd') as it:used=sum(1 for _ in it)
   resource.setrlimit(resource.RLIMIT_NOFILE,(min(limits[0],used+16),limits[1]))
   with self.assertRaisesRegex(Rejected,'reserve'):self.call()
   resource.setrlimit(resource.RLIMIT_NOFILE,limits)
   with budget(seconds=15):
    a=R._namespace_acquisition(self.tree)
    with os.scandir('/dev/fd') as it:used=sum(1 for _ in it)
    resource.setrlimit(resource.RLIMIT_NOFILE,(min(limits[0],used+12),limits[1]))
    while True:
     try:held.append(os.open('/dev/null',os.O_RDONLY))
     except OSError as e:self.assertEqual(e.errno,errno.EMFILE);break
    with self.assertRaises(OSError) as caught:a.collect(R.poll)
    self.assertEqual(caught.exception.errno,errno.EMFILE)
    a.close(caught.exception);self.assertTrue(a.closed)
  finally:
   resource.setrlimit(resource.RLIMIT_NOFILE,limits)
   for fd in held:os.close(fd)
   if a is not None:a.close()
  self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_fault_boundaries_all_close_and_first_failure(self):
  for boundary in ('fstat','identity','listing','hash'):
   with self.subTest(boundary=boundary):
    realopen=os.open;realclose=os.close;opened=[];closed=[]
    def op(*args,**kw):fd=realopen(*args,**kw);opened.append(fd);return fd
    def cl(fd):closed.append(fd);return realclose(fd)
    owner,name={'fstat':(F.os,'fstat'),'identity':(F,'persistent_fd'),'listing':(F.os,'scandir'),'hash':(F.hashlib,'sha256')}[boundary]
    original=getattr(owner,name);seen=[0]
    def fault(*args,**kw):
     seen[0]+=1
     # Enter acquisition before failing; reserve's /dev/fd scan is real.
     if opened:raise OSError('FINITE_'+boundary)
     return original(*args,**kw)
    with patch.object(F.os,'open',op),patch.object(F.os,'close',cl),patch.object(owner,name,fault),self.assertRaisesRegex(OSError,'FINITE_'):self.call()
    self.assertEqual(sorted(opened),sorted(closed));self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_eviction_close_failure_has_no_recycled_retry(self):
  self.wide();closed=[];realclose=os.close;withheld=[];original=F._NamespaceRead._room
  def room(a,*args,**kw):
   if len(a.fds)>=a.MAX_DIRS and not withheld:
    def fail(fd):withheld.append(fd);raise OSError('EVICTION_CLOSE_PRIMARY')
    with patch.object(F.os,'close',fail):return original(a,*args,**kw)
   return original(a,*args,**kw)
  try:
   with patch.object(F._NamespaceRead,'_room',room),self.assertRaisesRegex(OSError,'EVICTION_CLOSE_PRIMARY'):self.call()
   self.assertEqual(len(withheld),1);self.assertIsNone(F._NAMESPACE_ACTIVE.get())
  finally:
   for fd in withheld:realclose(fd) # Explicit test-supervisor collection only.
 def test_budget_exit_cancel_after_closed_inventory(self):
  result=None;active=None;original=R.poll;last=[False]
  with self.assertRaisesRegex(HealthFailure,'CHECK_TIMEOUT'):
   with budget(seconds=15) as active:
    result=R.command_inventory(self.tree);self.assertIsNone(F._NAMESPACE_ACTIVE.get())
    active.deadline=time.monotonic()-1
  self.assertTrue(result) # Local comparison data never reaches a successful caller.
 def test_final_callback_owner_and_alias_refusal(self):
  for action in ('owner','case','nfc'):
   with self.subTest(action=action):
    with tempfile.TemporaryDirectory() as tmp:
     root=Path(tmp).resolve()/'native';root.mkdir();d=root/'control';d.mkdir();leaf=d/'a';leaf.write_bytes(b'a');tree=OwnedTree(root);poll=R.poll;n=[0]
     def mutate():
      n[0]+=1
      if n[0]==2:
       if action=='owner':d.chmod(0o777)
       if action=='case':d.rename(root/'CONTROL')
       if action=='nfc':leaf.rename(d/'e\u0301')
      poll()
     with patch.object(R,'poll',mutate),budget(seconds=15),self.assertRaises((Rejected,OSError)):R.command_inventory(tree)
     self.assertIsNone(F._NAMESPACE_ACTIVE.get())

 def test_control_value_capture_complete_only_after_close(self):
  for i in range(3):(self.root/'control'/f'{i:08d}-intent.json').write_bytes(json.dumps({'sequence':i}).encode())
  captured={'values':None}
  with budget(seconds=15):inventory=R.command_inventory(self.tree,control_values=captured)
  self.assertIsNone(F._NAMESPACE_ACTIVE.get());self.assertEqual(len(captured['values']),3)
  for name,raw in captured['values'].items():self.assertEqual(hashlib.sha256(raw).hexdigest(),inventory[name])
  captured={'values':None};poll=R.poll;n=[0]
  def fail():
   n[0]+=1
   if n[0]==6:raise InterruptedError('FINAL_CAPTURE_CALLBACK')
   poll()
  with patch.object(R,'poll',fail),budget(seconds=15),self.assertRaises(InterruptedError):R.command_inventory(self.tree,control_values=captured)
  self.assertIsNone(captured['values']);self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_safe_directory_mode_and_restored_membership_still_refuse(self):
  for action in ('mode','membership'):
   with self.subTest(action=action):
    with tempfile.TemporaryDirectory() as tmp:
     root=Path(tmp).resolve()/'native';root.mkdir();d=root/'control';d.mkdir(mode=0o700);(d/'a').write_bytes(b'a');n=[0];poll=R.poll
     def change():
      n[0]+=1
      if n[0]==2:
       if action=='mode':d.chmod(0o500)
       else:
        p=d/'transient';p.write_bytes(b'x');p.unlink()
      poll()
     with patch.object(R,'poll',change),budget(seconds=15),self.assertRaises(Rejected):R.command_inventory(OwnedTree(root))
     d.chmod(0o700);self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_reference_postpoll_and_decorator_exit_deny_return(self):
  from bridge.mac_local.health import bounded
  ref={'path':str(self.a),'sha256':hashlib.sha256(self.a.read_bytes()).hexdigest()};poll=R.poll;n=[0]
  def cancel():
   n[0]+=1
   if n[0]==2:raise InterruptedError('REFERENCE_POST_READ_CANCEL')
   poll()
  with patch.object(R,'poll',cancel),budget(seconds=15),self.assertRaisesRegex(InterruptedError,'POST_READ'):R.reference(ref)
  @bounded
  def checked():
   got=R.command_inventory(self.tree);self.assertIsNone(F._NAMESPACE_ACTIVE.get());CURRENT.get().deadline=time.monotonic()-1;return got
  with self.assertRaisesRegex(HealthFailure,'CHECK_TIMEOUT'):checked()
 def test_each_callback_foreign_fstat_owner_refuses(self):
  import types
  for at in (1,2,3):
   with self.subTest(callback=at):
    poll=R.poll;n=[0];real=os.fstat;ino=self.a.stat().st_ino
    def callback():n[0]+=1;poll()
    def changed(fd):
     st=real(fd)
     if n[0]>=at and st.st_ino==ino:
      fields={name:getattr(st,name) for name in dir(st) if name.startswith('st_')};fields['st_uid']=st.st_uid+1
      return types.SimpleNamespace(**fields)
     return st
    with patch.object(R,'poll',callback),patch.object(F.os,'fstat',changed),self.assertRaises(Rejected):self.call()
    self.assertIsNone(F._NAMESPACE_ACTIVE.get())
 def test_control_raw_memory_bound_never_exposes_partial_map(self):
  for i in range(6):(self.root/'control'/f'{i:08d}-intent.json').write_bytes(json.dumps({'sequence':i,'padding':'x'*200000}).encode())
  out={'values':None}
  with patch.object(F._NamespaceRead,'MAX_METADATA',1048576),budget(seconds=15),self.assertRaisesRegex(Rejected,'raw value bound'):R.command_inventory(self.tree,control_values=out)
  self.assertIsNone(out['values']);self.assertIsNone(F._NAMESPACE_ACTIVE.get())
