import copy, errno, json, unittest
from pathlib import Path
from unittest.mock import patch
import test_control_diagnostics as supplied
from bridge.mac_local import local as L, health as H
from bridge.mac_local.fault_control import Journal, ControlInterrupt
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

R=Path(__file__).resolve().parent
class Edges(unittest.TestCase):
 def setUp(self):
  self.f=supplied.ControlDiagnostics();self.f.setUp();self.addCleanup(self.f.doCleanups)
  self.r=self.f.r;self.d=self.f.d
 def note(self,name,v):(self.d.tree.root/(name+'.json')).write_text(json.dumps(v,indent=2)+'\n')
 def test_contention_then_read_failure_then_good_read_is_latched(self):
  q=self.r.control.request(self.r.control_target());self.r.control.cancel(q['request_id'])
  raw=self.d.tree.read('fault-control.json');other=Journal(OwnedTree(self.d.tree.root));calls=[]
  with other.locked():
   self.assertFalse(self.r.sync_hold());self.assertIsNone(self.r.health.diagnostics['control_failure'])
  with self.r.control_dispatch():calls.append('before-failure')
  with patch.object(self.r.control,'hold',side_effect=OSError(errno.EIO,'PRIVATE')):self.assertTrue(self.r.sync_hold())
  self.assertIsNone(self.r.control.hold(self.r.control_instance()))
  self.assertTrue(self.r.sync_hold())
  with self.assertRaises(ControlInterrupt):
   with self.r.control_dispatch():calls.append('after-failure')
  self.assertEqual(calls,['before-failure']);self.assertEqual(raw,self.d.tree.read('fault-control.json'))
  effects=self.d.store.db.execute('SELECT count(*) FROM effects').fetchone()[0];self.assertEqual(effects,0)
  self.note('recovery-latch',{'callbacks':calls,'effects':effects,'journal_unchanged':True,'good_read_hold':None,'latched':self.r.control_held,'diagnostics':self.r.health.record()['diagnostics']})
 def test_preparing_cancelled_expired_block_after_successful_reads(self):
  observations=[]
  for state in ('PREPARING','CANCELLED','EXPIRED'):
   fixture=supplied.ControlDiagnostics();fixture.setUp()
   try:
    r,d=fixture.r,fixture.d;at=[1000.];r.control.clock=lambda:at[0];r.control.wall=lambda:at[0]
    q=r.control.request(r.control_target());r.control.preparing(q['request_id'],r.control_target())
    if state=='CANCELLED':r.control.cancel(q['request_id'])
    if state=='EXPIRED':at[0]+=16;r.control.inspect(q['request_id'])
    raw=d.tree.read('fault-control.json');calls=[]
    for _ in range(2):
     self.assertTrue(r.sync_hold())
     with self.assertRaises(ControlInterrupt):
      with r.control_dispatch():calls.append('effect')
    self.assertEqual(calls,[]);self.assertEqual(raw,d.tree.read('fault-control.json'))
    effects=d.store.db.execute('SELECT count(*) FROM effects').fetchone()[0];self.assertEqual(effects,0)
    observations.append({'state':state,'callbacks':len(calls),'effects':effects,'journal_unchanged':True})
   finally:fixture.doCleanups()
  self.note('committed-obligations',observations)
 def test_signal_history_cannot_rewind_to_cancelled(self):
  # Public journal methods create a valid legacy direct-READY unknown tail.
  # Both effect functions are finite in-memory callbacks; no OS signal exists.
  target=self.r.control_target();q=self.r.control.request(target);rid=q['request_id'];calls=[]
  self.r.control.ready(rid,target,children=0,transaction=False)
  self.r.control.commit(rid,target,lambda:calls.append('verify'),lambda _:calls.append('send'))
  self.r.control.result(rid,{'exit_type':'UNCONFIRMED','mechanism':'SYNTHETIC_ONLY'})
  v=L.strict_json(self.d.tree.read('fault-control.json'));row=v['requests'][rid]
  row.update(state='CANCELLED',signal_committed=False,signal_syscall_returned=False)
  row['history'].append({'state':'CANCELLED','at':L.now(),'mono':self.r.control.clock(),'signal_committed':False})
  raw=encode(v);self.d.tree.write('fault-control.json',raw,replace=True)
  rejected=False
  try:self.r.control.assert_dispatch_allowed(self.r.control_instance())
  except L.Rejected:rejected=True
  self.note('signal-history-rewind',{'input':v,'rejected':rejected,'journal_unchanged':raw==self.d.tree.read('fault-control.json'),'initial_synthetic_callbacks':calls,'effects':self.d.store.db.execute('SELECT count(*) FROM effects').fetchone()[0]})
  self.assertTrue(rejected,'Committed/unknown history was accepted as CANCELLED with cleared signal flags')
 def test_short_self_cycle_and_long_cause_chains_are_detached(self):
  for name,length,cycle in [('self',1,True),('finite',2,False),('long',20,False),('cycle',8,True)]:
   s=H.Session(self.d,lambda:False,lambda:None);errors=[L.Rejected('PRIVATE/path argv output') for _ in range(length)]
   for a,b in zip(errors,errors[1:]):a.__cause__=b
   if cycle:errors[-1].__cause__=errors[0]
   else:errors[-1].__cause__=PermissionError(errno.EACCES,'PRIVATE')
   s.record_failure(errors[0],operation='DEPENDENCY_CHECK')
   first=copy.deepcopy(s.record()['diagnostics']['first_failure'])
   s.record_failure(errors[0],operation='CONTROL_HOLD_READ',control=True)
   for _ in range(8):s.record_failure(errors[0],operation='CHILD_CLEANUP',secondary=True)
   d=s.record()['diagnostics'];self.assertEqual(d['first_failure'],first);self.assertLessEqual(len(first['causes']),4);self.assertEqual(len(d['secondary']),4)
   self.assertNotIn('PRIVATE',json.dumps(d));d['first_failure']['causes'].append({'changed':True})
   self.assertEqual(s.record()['diagnostics']['first_failure'],first)

class HistoryGraph(unittest.TestCase):
 setUp=Edges.setUp
 def record(self,state):
  # Each prefix comes from real public methods; only the candidate edge is synthetic.
  j=self.r.control;t=self.r.control_target();j.clock=lambda:1000.;j.wall=lambda:1000.
  self.d.tree.write('fault-control.json',encode({'schema':1,'legacy':None,'requests':{}}),replace=True)
  q=j.request(t);rid=q['request_id'];callbacks=[]
  if state=='PREPARING':j.preparing(rid,t)
  if state in ('READY','SIGNAL_COMMITTED','OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'):
   j.ready(rid,t,children=0,transaction=False)
  if state in ('SIGNAL_COMMITTED','OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'):
   j.commit(rid,t,lambda:callbacks.append('verify'),lambda _:callbacks.append('send'))
  if state in ('OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'):
   j.result(rid,{'exit_type':'SIGKILL' if state=='TERMINATED_ABNORMAL' else 'UNCONFIRMED','mechanism':'SYNTHETIC_ONLY'})
  if state=='CANCELLED':j.cancel(rid)
  if state=='EXPIRED':j.clock=lambda:1016.;j.wall=lambda:1016.;j.inspect(rid)
  if state=='INVALIDATED':
   other=copy.deepcopy(t);other['instance_id']='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';j.pending(other)
  self.assertEqual(callbacks,['verify','send'] if state in ('SIGNAL_COMMITTED','OUTCOME_UNKNOWN','TERMINATED_ABNORMAL') else [])
  return rid,L.strict_json(self.d.tree.read('fault-control.json'))
 def reject_boundaries(self,raw,rid):
  j=self.r.control;t=self.r.control_target();calls=[]
  for action in (lambda:j.hold(t),lambda:j.inspect(rid),lambda:j.pending(t),lambda:j.cancel(rid),
                 lambda:j.ready(rid,t,children=0,transaction=False),lambda:j.request(t),
                 lambda:j.commit(rid,t,lambda:calls.append('verify'),lambda _:calls.append('send'))):
   with self.assertRaises(L.Rejected):action()
   self.assertEqual(self.d.tree.read('fault-control.json'),raw)
  with self.assertRaises(L.Rejected):
   with self.r.control_dispatch():calls.append('business')
  self.assertEqual(calls,[]);self.assertEqual(self.d.store.db.execute('SELECT count(*) FROM effects').fetchone()[0],0)
  self.assertEqual(self.d.tree.read('fault-control.json'),raw)
 def test_transition_graph_at_installed_authority_boundaries(self):
  allowed={'REQUESTED':{'PREPARING','READY','CANCELLED','EXPIRED','INVALIDATED'},
   'PREPARING':{'READY','CANCELLED','EXPIRED','INVALIDATED'},'READY':{'SIGNAL_COMMITTED','CANCELLED','EXPIRED','INVALIDATED'},
   'SIGNAL_COMMITTED':{'SIGNAL_COMMITTED','OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'},
   'OUTCOME_UNKNOWN':{'OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'},
   'CANCELLED':set(),'EXPIRED':set(),'INVALIDATED':set(),'TERMINATED_ABNORMAL':set()}
  committed={'SIGNAL_COMMITTED','OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'}
  for left in allowed:
   for right in allowed:
    with self.subTest(previous=left,next=right):
     rid,v=self.record(left);row=v['requests'][rid]
     event={'state':right,'at':L.now(),'mono':self.r.control.clock()}
     if right=='PREPARING':event['hold_committed']=True;row['hold_committed']=True
     row['history'].append(event);row['state']=right;row['signal_committed']=right in committed
     if right not in committed:row['signal_syscall_returned']=False
     raw=encode(v);self.d.tree.write('fault-control.json',raw,replace=True)
     if right in allowed[left]:
      self.r.control.hold(self.r.control_target());self.assertEqual(raw,self.d.tree.read('fault-control.json'))
     else:self.reject_boundaries(raw,rid)
 def test_signal_rewind_blocks_runner_callback_and_new_request(self):
  rid,v=self.record('OUTCOME_UNKNOWN');raw=self.d.tree.read('fault-control.json');calls=[]
  with self.assertRaises(L.Rejected):
   with self.r.control_dispatch():calls.append('business')
  with self.assertRaises(L.Rejected):self.r.control.request(self.r.control_target())
  self.assertEqual(calls,[]);self.assertEqual(raw,self.d.tree.read('fault-control.json'))
  row=v['requests'][rid];row.update(state='CANCELLED',signal_committed=False,signal_syscall_returned=False)
  row['history'].append({'state':'CANCELLED','at':L.now(),'mono':self.r.control.clock(),'signal_committed':False})
  raw=encode(v);self.d.tree.write('fault-control.json',raw,replace=True);self.reject_boundaries(raw,rid)
 def test_commitment_and_return_observations_cannot_be_cleared(self):
  rid,original=self.record('OUTCOME_UNKNOWN')
  for label in ('current_return','historical_commit_false','historical_return_false','precommit_true'):
   with self.subTest(case=label):
    v=copy.deepcopy(original);row=v['requests'][rid]
    if label=='current_return':row['signal_syscall_returned']=False
    elif label=='historical_commit_false':row['history'][-1]['signal_committed']=False
    elif label=='historical_return_false':row['history'][-1]['syscall_returned']=False
    else:row['history'][0]['signal_committed']=True
    raw=encode(v);self.d.tree.write('fault-control.json',raw,replace=True);self.reject_boundaries(raw,rid)
 def test_repeated_unknown_and_legacy_flag_omissions_preserved(self):
  rid,v=self.record('SIGNAL_COMMITTED');j=self.r.control
  for _ in range(3):j.result(rid,{'exit_type':'UNCONFIRMED','mechanism':'SYNTHETIC_ONLY'})
  raw=self.d.tree.read('fault-control.json');self.assertEqual(j.inspect(rid)['state'],'OUTCOME_UNKNOWN')
  with self.assertRaises(L.Rejected):j.request(self.r.control_target())
  self.assertEqual(raw,self.d.tree.read('fault-control.json'))
  self.assertTrue(j.result(rid,{'exit_type':'SIGKILL','mechanism':'SYNTHETIC_ONLY'})['signal_committed'])
  raw=self.d.tree.read('fault-control.json');j.cancel(rid);j.ready(rid,self.r.control_target(),children=0,transaction=False)
  self.assertEqual(raw,self.d.tree.read('fault-control.json'))

class GuidanceParagraphs(unittest.TestCase):
 def test_guidance_is_renderable_paragraphs_without_literal_separators(self):
  root=Path(__file__).resolve().parents[1]
  starts={'desktop/README.md':'Inspection recovery:',
          'docs/RECOVERY.md':'The App may show conditional Desktop Folder guidance',
          'docs/RELEASE-NOTES.md':'The undelivered 1.1.2 candidate validates'}
  for name,prefix in starts.items():
   with self.subTest(document=name):
    paragraphs=(root/name).read_text().rstrip().split('\n\n')
    selected=[paragraph for paragraph in paragraphs if paragraph.startswith(prefix)]
    self.assertEqual(len(selected),1)
    self.assertNotIn('\\n',selected[0])
    self.assertIn('inspection',selected[0])
