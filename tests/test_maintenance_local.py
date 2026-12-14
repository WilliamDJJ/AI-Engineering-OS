"""Real owned APFS journal/locks/installed CLI; synthetic authority storage only.

These are storage protocol tests, not native-approval authentication tests.
Native admission is separately tested through the source-bound private parser.
"""
import copy,fcntl,hashlib,json,os,subprocess,sys,time,unittest,uuid,tempfile
from pathlib import Path
from bridge.mac_local import installation as I
from bridge.mac_local import maintenance_admission as M
from bridge.mac_local import fs_identity as F
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.health import budget,HealthFailure
from bridge.mac_local.local import Rejected
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode
O=None

class LocalJournal(unittest.TestCase):
 def setUp(self):
  global O
  self.storage=tempfile.TemporaryDirectory(prefix='aieb-maintenance-journal-');self.addCleanup(self.storage.cleanup);O=Path(self.storage.name)
  for name in ('tmp','registrations','commands'):(O/name).mkdir()
  self.id=str(uuid.uuid4());self.root=O/'tmp'/('local-journal-'+self.id)
  (O/'registrations'/('journal-'+self.id+'.json')).write_text(json.dumps({'method':self.id if not hasattr(self,'_testMethodName') else self._testMethodName,'fixture':str(self.root),'operation':self.id,'purpose':'Isolated owned storage/CLI/cancellation; no native approval or operational effects','expected_effects':'Own journal states and finite CLI reads/cancel only; zero stops/DB/provider'},indent=2)+'\n')
  self.root.mkdir(mode=0o700);(self.root/'fault-control.lock').touch(mode=0o600);(self.root/'service-control.lock').touch(mode=0o600)
  self.dep=Deployment.mock(self.root);d=self.root/'deployment.json';d.write_bytes(self.dep.encoded)
  self.c={'domain_id':self.id,'generation':1,'root':str(self.root),'genesis':{'root_identity':F.persistent(self.root)},'deployment':{'path':str(d),'sha256':self.dep.sha}}
  self.config=self.root/'config.json';self.config.write_bytes(encode(self.c));self.context=budget();self.context.__enter__();self.addCleanup(self.context.__exit__,None,None,None)
  self.j=M.Journal(self.c);h='a'*64
  self.scope={'domain_id':self.id,'generation':1,'config_sha256':M.digest(self.c),'operation_id':self.id,'root':str(self.root),'input_sha256':h,'continuation':{'path':'finite-envelope','sha256':h},'procedure':{'path':'finite-procedure','sha256':h},'target_sha256':h,'expires_at':int(time.time()*1000)+60000,'deployment_sha256':self.dep.sha,'review':{'finite':True},'decision':{'finite':True}}
 def prepare(self):return self.j.begin(self.scope,'synthetic boot')
 def commit(self,r):
  evidence={'rows':[{'id':self.id,'finite_storage_fixture':True}],'review_tasks':[self.id],'inventory_sha256':'b'*64,'inventory_count':1,'predecessor_review':{},'binding_sha256':M.digest(self.scope),'validated_at':int(time.time()*1000)}
  return self.j.commit(r,evidence,boot='synthetic boot')
 def cli(self,verb):
  argv=[sys.executable,'-I','-B','-S',str(I.entry_path()),'maintenance-local',verb,'--config',str(self.config)]
  label=self.id+'-'+verb+'-'+str(uuid.uuid4());(O/'registrations'/(label+'.json')).write_text(json.dumps({'argv':argv,'fixture':str(self.root),'config_sha256':hashlib.sha256(self.config.read_bytes()).hexdigest(),'expected':'Only local status/cancel; no operational effect'})+'\n')
  start=time.monotonic();r=subprocess.run(argv,capture_output=True,text=True,timeout=20)
  (O/'commands'/(label+'.json')).write_text(json.dumps({'argv':argv,'exit':r.returncode,'stdout':r.stdout,'stderr':r.stderr,'wall':time.monotonic()-start,'collected':True})+'\n')
  self.assertEqual(r.returncode,0,r.stderr);return json.loads(r.stdout)
 def test_admission_idempotence_conflict_and_original_expiry(self):
  self.assertEqual(self.j.status()['state'],'NOT_ADMITTED');r=self.prepare();self.assertFalse(self.j.status()['authority']);admitted=self.commit(r)
  self.assertEqual(self.j.begin(self.scope,'synthetic boot'),admitted)
  self.assertEqual(self.j.current(self.scope,'synthetic boot')['scope']['expires_at'],self.scope['expires_at'])
  changed={**self.scope,'expires_at':self.scope['expires_at']+1}
  with self.assertRaises(Rejected):self.j.begin(changed,'synthetic boot')
  with self.assertRaises(Rejected):self.j.current(changed,'synthetic boot')
 def test_cancel_preparation_wins_and_retains_collection_obligation(self):
  r=self.prepare();result=self.cli('cancel');self.assertTrue(result['cancellation_recorded']);self.assertTrue(result['pending_reconciliation']);self.assertFalse(result['authority'])
  with self.assertRaises(Rejected):self.commit(r)
  with self.assertRaises(Rejected):self.j.current(self.scope,'synthetic boot')
  self.assertEqual(self.cli('cancel'),result)
 def test_cancel_independent_of_execution_lock_and_no_revive(self):
  r=self.prepare();self.commit(r)
  with F.opened(self.root/'service-control.lock') as fd:
   fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
   result=self.cli('cancel');self.assertEqual(result['state'],'CANCELLED')
  with self.assertRaises(Rejected):self.j.current(self.scope,'synthetic boot')
  self.assertEqual(self.j.begin(self.scope,'synthetic boot')['state'],'CANCELLED')
  self.assertEqual(self.cli('status')['state'],'CANCELLED')
 def test_unknown_effect_cancel_and_restart_preserve_obligation(self):
  self.commit(self.prepare());self.j.effect_pending(self.scope,'synthetic boot')
  before=(self.root/'fault-control.json').read_bytes();self.assertEqual(self.cli('status')['state'],'PENDING_RECONCILIATION')
  self.assertEqual((self.root/'fault-control.json').read_bytes(),before)
  result=self.cli('cancel');self.assertTrue(result['pending_reconciliation']);self.assertTrue(result['cancellation_recorded']);self.assertFalse(result['authority'])
  self.assertEqual(self.cli('status'),result)
  with self.assertRaises(Rejected):self.j.effect_pending(self.scope,'synthetic boot')
 def test_forged_receipt_lock_replacement_and_held_lock(self):
  self.commit(self.prepare());path=self.root/'fault-control.json';original=path.read_bytes();v=json.loads(original);v[M.KEY]['history']=v[M.KEY]['history'][1:];path.write_bytes(encode(v))
  with self.assertRaises(Rejected):self.j.status()
  path.write_bytes(original)
  lock=self.root/'fault-control.lock';lock.rename(self.root/'retained-lock');lock.touch(mode=0o600)
  with self.assertRaises(Rejected):self.j.status()
  self.assertEqual(path.read_bytes(),original)
 def test_expiry_shorter_budget_and_failed_prepare_no_authority(self):
  r=self.prepare()
  with self.assertRaises(Rejected):self.j.begin(self.scope,'synthetic boot')
  self.assertFalse(self.j.status()['authority'])
  self.commit(r);j=M.Journal(self.c,wall=lambda:self.scope['expires_at']/1000,clock=lambda:r['prepared_mono']+(self.scope['expires_at']/1000-r['prepared_wall']))
  self.assertEqual(j.status()['state'],'EXPIRED')
  with self.assertRaises(Rejected):j.effect_pending(self.scope,'synthetic boot')
  # Use a separately inherited budget outside the fixture's current scope.
  self.context.__exit__(None,None,None);self._cleanups=[]
  with self.assertRaises(HealthFailure),budget(seconds=.02):
   time.sleep(.025);M.Journal(self.c).status()

 def test_cancel_before_preparation_is_durable_and_cannot_revive(self):
  result=self.cli('cancel');self.assertEqual(result['state'],'CANCELLED');self.assertFalse(result['pending_reconciliation'])
  self.assertEqual(self.cli('status'),result);self.assertEqual(self.cli('cancel'),result)
  with self.assertRaises(Rejected):self.prepare()
  self.assertFalse((self.root/M.RECEIPT).exists())
 def test_receipt_same_bytes_replacement_is_rejected(self):
  self.commit(self.prepare());p=self.root/M.RECEIPT;raw=p.read_bytes();p.rename(self.root/'retained-receipt');p.write_bytes(raw)
  with self.assertRaises(Rejected):self.j.current(self.scope,'synthetic boot')
  with self.assertRaises(Rejected):self.j.status()
  self.assertEqual((self.root/'retained-receipt').read_bytes(),raw)
 def test_interruption_between_witness_and_commit_has_no_authority(self):
  r=self.prepare();old=self.j.save
  def fail(value):raise OSError('finite crash before journal commit')
  self.j.save=fail
  with self.assertRaises(OSError):self.commit(r)
  self.j.save=old
  self.assertTrue((self.root/M.RECEIPT).exists());self.assertEqual(json.loads((self.root/'fault-control.json').read_bytes())[M.KEY]['state'],'PREPARING')
  with self.assertRaises(Rejected):self.j.current(self.scope,'synthetic boot')
  with self.assertRaises(Rejected):self.j.begin(self.scope,'synthetic boot')
 def test_concurrent_cancel_and_commit_have_one_order(self):
  # The actual separate CLI races this process's short journal transaction.
  r=self.prepare();argv=[sys.executable,'-I','-B','-S',str(I.entry_path()),'maintenance-local','cancel','--config',str(self.config)]
  reg=O/'registrations'/(self.id+'-race.json');reg.write_text(json.dumps({'argv':argv,'purpose':'one cancel child concurrent with exact commit','expected':'at most one receipt; no operational effects'})+'\n')
  child=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
  committed=False
  try:
   try:self.commit(r);committed=True
   except Rejected:pass
  finally:
   out,err=child.communicate(timeout=20)
   (O/'commands'/(self.id+'-race.json')).write_text(json.dumps({'argv':argv,'pid':child.pid,'exit':child.returncode,'stdout':out,'stderr':err,'collected':True,'commit_returned':committed})+'\n')
  if child.returncode==0:
   self.assertTrue(json.loads(out)['cancellation_recorded'])
   with self.assertRaises(Rejected):self.j.current(self.scope,'synthetic boot')
  else:
   self.assertIn('busy',err+out);self.assertTrue(committed)
   # This is reconciliation of a refused cancellation, no repeat effect.
   self.assertEqual(self.cli('cancel')['state'],'CANCELLED')
  self.assertLessEqual(len(list(self.root.glob(M.RECEIPT))),1)

 def test_collection_storage_is_idempotent_and_never_revives_authority(self):
  self.commit(self.prepare());self.j.effect_pending(self.scope,'synthetic boot')
  # Storage-only comparison obligations; real producer independently verifies
  # the installed final-review/evolution/admission chain before this API.
  proof={k:{'synthetic_storage_test':True} for k in ('stages','final_review','successor_config_sha256','plan_sha256','evolution','admission','preserved_obligations')}
  prior=self.j.evidence(self.scope);result=self.j.collect(self.scope,proof,boot='later synthetic boot')
  self.assertEqual(self.j.collect(self.scope,proof,boot='later synthetic boot'),result)
  status=self.cli('status');self.assertEqual(status['collection_state'],'UNVERIFIED');self.assertFalse(status['authority']);self.assertTrue(status['pending_reconciliation']);self.assertFalse(status['upgrade_succeeded'])
  self.assertEqual(self.j.evidence(self.scope)['history'],prior['history'])
  with self.assertRaises(Rejected):self.j.effect_pending(self.scope,'synthetic boot')
  with self.assertRaises(Rejected):self.j.collect(self.scope,{**proof,'plan_sha256':'changed'},boot='later synthetic boot')
  self.assertEqual(self.j.evidence(self.scope)['collection'],result)
 def test_late_collection_preserves_cancel_and_original_expiry(self):
  self.commit(self.prepare());self.j.effect_pending(self.scope,'synthetic boot');self.j.cancel()
  prior=self.j.evidence(self.scope);proof={k:{'synthetic_storage_test':True} for k in ('stages','final_review','successor_config_sha256','plan_sha256','evolution','admission','preserved_obligations')}
  late=M.Journal(self.c,wall=lambda:self.scope['expires_at']/1000+1)
  late.collect(self.scope,proof,boot='new boot: historical observation only')
  status=late.status();self.assertTrue(status['expired']);self.assertTrue(status['cancellation_recorded']);self.assertFalse(status['authority']);self.assertTrue(status['pending_reconciliation']);self.assertFalse(status['upgrade_succeeded'])
  self.assertEqual(late.evidence(self.scope)['history'],prior['history']);self.assertEqual(late.evidence(self.scope)['scope']['expires_at'],self.scope['expires_at'])
