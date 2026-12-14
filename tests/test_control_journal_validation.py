"""Ordinary installed parser/control/diagnostics cases; no OS signals/providers."""
import copy,errno,json,unittest
from pathlib import Path
from unittest.mock import patch
import test_control_diagnostics as supplied
from bridge.mac_local import health as H,local as L
from bridge.mac_local.fault_control import ControlInterrupt
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

class Independent(unittest.TestCase):
 def setUp(self):
  self.f=supplied.ControlDiagnostics();self.f.setUp();self.addCleanup(self.f.doCleanups)
  self.r=self.f.r;self.d=self.f.d
 def seed(self):
  q=self.r.control.request(self.r.control_target())
  return q,L.strict_json(self.d.tree.read('fault-control.json'))
 def save(self,v):
  raw=encode(v);self.d.tree.write('fault-control.json',raw,replace=True);return raw
 def evidence(self,label,v):
  (self.d.tree.root/(label+'.json')).write_text(json.dumps(v,indent=2)+'\n')
 def test_large_integer_deadline_is_bounded_rejection(self):
  q,v=self.seed();row=v['requests'][q['request_id']]
  row.update(requested_mono=10**400,deadline_mono=10**400+15,requested_wall=10**400)
  raw=self.save(v);self.evidence('large-number-input',v)
  try:
   with self.assertRaises(L.Rejected):self.r.poll_control()
  finally:
   self.evidence('large-number-observed',{'journal_unchanged':raw==self.d.tree.read('fault-control.json'),'control_held':self.r.control_held,'diagnostics':self.r.health.record()['diagnostics'],'effects':self.d.store.db.execute('SELECT count(*) FROM effects').fetchone()[0]})
  self.assertTrue(self.r.control_held)
 def test_malformed_history_prefix_and_hold_flags_rejected(self):
  q,v=self.seed();row=v['requests'][q['request_id']]
  for label,changes in [('history_prefix',{'history':[None,*row['history']]}),('hold_flag',{'hold_committed':[]}),('signal_flag',{'signal_committed':'false'})]:
   with self.subTest(label=label):
    bad=copy.deepcopy(v);bad['requests'][q['request_id']].update(changes);raw=self.save(bad)
    try:
     with self.assertRaises(L.Rejected):self.r.control.hold(self.r.control_instance())
    finally:self.assertEqual(raw,self.d.tree.read('fault-control.json'))
 def test_cancelled_and_expired_late_ready_never_send(self):
  for terminal in ('CANCELLED','EXPIRED'):
   with self.subTest(terminal=terminal):
    at=[1000.];self.r.control.clock=lambda:at[0];self.r.control.wall=lambda:at[0]
    q=self.r.control.request(self.r.control_target());rid=q['request_id'];target=self.r.control_target()
    self.r.control.preparing(rid,target)
    if terminal=='CANCELLED':self.r.control.cancel(rid)
    else:at[0]+=16;self.r.control.inspect(rid)
    raw=self.d.tree.read('fault-control.json');record=self.r.control.ready(rid,target,children=0,transaction=False)
    self.assertEqual(record['state'],terminal);self.assertTrue(record['hold_committed'])
    verify=[];sends=[]
    with self.assertRaises(L.Rejected):self.r.control.commit(rid,target,lambda:verify.append(1),lambda pid:sends.append(pid))
    self.assertEqual((verify,sends),([],[]));self.assertEqual(raw,self.d.tree.read('fault-control.json'))
    self.assertTrue(self.r.sync_hold())
 def test_unknown_effect_blocks_other_instance_without_mutation(self):
  target=self.r.control_target();q=self.r.control.request(target);rid=q['request_id']
  self.r.control.preparing(rid,target);self.r.control.ready(rid,target,children=0,transaction=False)
  calls=[];self.r.control.commit(rid,target,lambda:calls.append('verify'),lambda _:calls.append('send'))
  self.r.control.result(rid,{'exit_type':'UNCONFIRMED','mechanism':'SYNTHETIC_ONLY'})
  self.assertEqual(calls,['verify','send']);raw=self.d.tree.read('fault-control.json')
  other=copy.deepcopy(self.r.control_target());other['instance_id']='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
  self.assertEqual(self.r.control.pending(other)['request_id'],q['request_id'])
  with self.assertRaises(L.Rejected):self.r.control.assert_dispatch_allowed(other)
  self.assertEqual(raw,self.d.tree.read('fault-control.json'));self.assertEqual(self.d.store.db.execute('SELECT count(*) FROM effects').fetchone()[0],0)
 def test_actual_tree_open_failures_keep_errno_and_bytes(self):
  q,v=self.seed();raw=self.d.tree.read('fault-control.json');real=L.os.open;path=self.root_path()
  for number in (errno.ENOENT,errno.EIO,errno.EACCES):
   with self.subTest(errno=number):
    self.r.control_held=False;self.r.health.diagnostics['control_failure']=None
    def fail(p,*args,**kw):
     if Path(p)==path:raise OSError(number,'SYNTHETIC_PRIVATE_PATH')
     return real(p,*args,**kw)
    with patch.object(L.os,'open',fail):self.assertTrue(self.r.sync_hold())
    diag=self.r.health.record()['diagnostics']['control_failure'];self.assertEqual(diag['errno'],number)
    self.assertNotIn('SYNTHETIC_PRIVATE_PATH',json.dumps(diag));self.assertEqual(raw,self.d.tree.read('fault-control.json'))
 def root_path(self):return self.d.tree.root/'fault-control.json'
 def test_nonfinite_boolean_and_bad_target_rejection_preserves_bytes(self):
  q,v=self.seed()
  for field,val in [('requested_mono',True),('requested_wall',False),('deadline_mono','15'),('target',[]),('history',{})]:
   with self.subTest(field=field):
    bad=copy.deepcopy(v);bad['requests'][q['request_id']][field]=val;raw=self.save(bad)
    with self.assertRaises(L.Rejected):self.r.control.hold(self.r.control_instance())
    self.assertEqual(raw,self.d.tree.read('fault-control.json'))
  for number in (b'NaN',b'Infinity',b'1e999'):
   raw=encode(v).replace(b'"requested_wall":'+str(v['requests'][q['request_id']]['requested_wall']).encode(),b'"requested_wall":'+number)
   self.d.tree.write('fault-control.json',raw,replace=True)
   with self.assertRaises(L.Rejected):self.r.control.hold(self.r.control_instance())
   self.assertEqual(raw,self.d.tree.read('fault-control.json'))
 def test_success_and_copy_do_not_erase_first_failure(self):
  self.r.health.record_failure(L.Rejected('SECRET'),operation='DEPENDENCY_CHECK');first=copy.deepcopy(self.r.health.diagnostics['first_failure'])
  self.r.health.begin();self.r.health.complete()
  self.assertEqual(first,self.r.health.diagnostics['first_failure'])
  self.r.health.record_failure(PermissionError(errno.EACCES,'SECRET'),operation='CONTROL_HOLD_READ',control=True)
  self.r.health.diagnostics['contention_count']=2147483647;self.r.health.control_contention()
  view=self.r.health.record();view['diagnostics']['control_failure']['errno']=0
  self.assertEqual(self.r.health.diagnostics['control_failure']['errno'],errno.EACCES)
  self.assertEqual(self.r.health.diagnostics['contention_count'],2147483647)
  sample=self.f.sample();sample['health'].pop('diagnostics');self.assertIsNone(H.assess(sample)['diagnostics'])
 def test_valid_legacy_terminal_records_preserved(self):
  q,v=self.seed();self.r.control.cancel(q['request_id']);raw=self.d.tree.read('fault-control.json')
  self.assertIsNone(self.r.control.hold(self.r.control_instance()));self.r.control.assert_dispatch_allowed(self.r.control_instance())
  self.assertEqual(raw,self.d.tree.read('fault-control.json'))
 def test_available_parse_cause_retained_without_text(self):
  raw=b'{"private":"\xff"}';self.d.tree.write('fault-control.json',raw,replace=True)
  try:self.r.control.hold(self.r.control_instance())
  except L.Rejected as e:self.assertIsInstance(e.__cause__,UnicodeDecodeError)
  self.assertTrue(self.r.sync_hold());diag=self.r.health.record()['diagnostics']['control_failure']
  self.evidence('parse-cause-observed',diag)
  self.assertNotIn('private',json.dumps(diag))
  # The contract requests an available cause. Its representation need not use a particular field name.
  self.assertTrue(any(s in json.dumps(diag) for s in ('UnicodeDecodeError','UNICODE','UTF8','UTF_8','DECODE')),diag)

class BoundaryAdjacency(unittest.TestCase):
 setUp=Independent.setUp
 seed=Independent.seed
 save=Independent.save
 # Only new methods are selected from this subclass by the evidence runner.
 def test_cancelled_malformed_hold_never_dispatches(self):
  q,v=self.seed();rid=q['request_id'];self.r.control.preparing(rid,self.r.control_target());self.r.control.cancel(rid)
  v=L.strict_json(self.d.tree.read('fault-control.json'));v['requests'][rid]['hold_committed']=[];raw=self.save(v)
  self.assertTrue(self.r.sync_hold());calls=[]
  with self.assertRaises(L.Rejected):
   with self.r.control_dispatch():calls.append(1)
  self.assertEqual(calls,[]);self.assertEqual(raw,self.d.tree.read('fault-control.json'))
 def test_clock_bound_and_arithmetic_are_finite(self):
  from bridge.mac_local.fault_control import MAX_CLOCK_SECONDS as limit
  for start in (0,1000.,2**40,limit-15):
   self.r.control.clock=lambda:start;self.r.control.wall=lambda:start
   q,v=self.seed();row=v['requests'][q['request_id']];row.update(requested_mono=start,requested_wall=start,deadline_mono=start+15)
   self.r.control.clock=lambda:start;self.r.control.wall=lambda:start
   self.assertTrue(self.r.control.valid(row));self.r.control.clock=lambda:start+15
   self.assertFalse(self.r.control.valid(row))
   self.d.tree.write('fault-control.json',encode({'schema':1,'legacy':None,'requests':{}}),replace=True)
  for bad in (10**400,float('inf'),float('nan'),True,-1):
   self.r.control.clock=lambda:bad
   with self.assertRaises(L.Rejected):self.r.control.request(self.r.control_target())
 def test_every_history_entry_and_boolean_are_validated(self):
  q,v=self.seed();rid=q['request_id']
  for event in (None,[],{'state':'REQUESTED','mono':10**400,'at':L.now()}, {'state':'REQUESTED','mono':0,'at':None}, {'state':'REQUESTED','mono':0,'at':L.now(),'exit_verified':1}, {'state':'PREPARING','mono':0,'at':L.now(),'hold_committed':False}):
   with self.subTest(event=event):
    bad=copy.deepcopy(v);bad['requests'][rid]['history'].insert(0,event);raw=self.save(bad)
    with self.assertRaises(L.Rejected):self.r.control.hold(self.r.control_instance())
    self.assertEqual(raw,self.d.tree.read('fault-control.json'))
  for flag in ('hold_committed','signal_committed','signal_syscall_returned'):
   for value in (0,1,None,[],{},'false'):
    bad=copy.deepcopy(v);bad['requests'][rid][flag]=value;raw=self.save(bad)
    with self.assertRaises(L.Rejected):self.r.control.hold(self.r.control_instance())
    self.assertEqual(raw,self.d.tree.read('fault-control.json'))
 def test_lost_hold_and_terminal_history_cannot_gain_authority(self):
  q,v=self.seed();rid=q['request_id'];self.r.control.preparing(rid,self.r.control_target());self.r.control.cancel(rid)
  v=L.strict_json(self.d.tree.read('fault-control.json'))
  for lost in (False,None):
   bad=copy.deepcopy(v)
   if lost is None:bad['requests'][rid].pop('hold_committed')
   else:bad['requests'][rid]['hold_committed']=lost
   raw=self.save(bad)
   with self.assertRaises(L.Rejected):self.r.control.assert_dispatch_allowed(self.r.control_instance())
   self.assertEqual(raw,self.d.tree.read('fault-control.json'))
  v['requests'][rid]['state']='READY';v['requests'][rid]['history'].append({'state':'READY','mono':self.r.control.clock(),'at':L.now()});self.save(v)
  with self.assertRaises(L.Rejected):self.r.control.inspect(rid)
 def test_cause_chain_is_bounded_cyclic_and_private(self):
  errors=[L.Rejected('PRIVATE') for _ in range(8)]
  for a,b in zip(errors,errors[1:]):a.__cause__=b
  errors[-1].__cause__=errors[0]
  self.r.health.record_failure(errors[0],operation='CONTROL_PENDING',control=True)
  d=self.r.health.record()['diagnostics'];self.assertEqual(len(d['first_failure']['causes']),4);self.assertNotIn('PRIVATE',json.dumps(d))
  first=copy.deepcopy(d['first_failure']);later=L.Rejected('private');later.__cause__=PermissionError(errno.EACCES,'SECRET_PATH')
  self.r.health.record_failure(later,operation='CHILD_CLEANUP',secondary=True)
  d=self.r.health.record()['diagnostics'];self.assertEqual(d['first_failure'],first)
  self.assertEqual(d['secondary'][0]['causes'][0],{'classification':'FILE_ACCESS_DENIED','errno':errno.EACCES})
 def test_json_syntax_cause_preserved(self):
  self.d.tree.write('fault-control.json',b'{',replace=True);self.assertTrue(self.r.sync_hold())
  self.assertEqual(self.r.health.record()['diagnostics']['control_failure']['causes'][0]['classification'],'JSON_SYNTAX_ERROR')
 def test_valid_historical_commit_result_and_direct_ready_forms(self):
  from bridge.mac_local.fault_control import Journal
  from bridge.mac_local.domain import OwnedTree
  import tempfile,uuid
  for preparing in (False,True):
   for outcome in ('SIGKILL','UNCONFIRMED'):
    with self.subTest(preparing=preparing,outcome=outcome),tempfile.TemporaryDirectory(dir=self.d.tree.root) as directory:
     journal=Journal(OwnedTree(Path(directory)),clock=lambda:100,wall=lambda:1000)
     target=self.r.control_target();q=journal.request(target);rid=q['request_id']
     if preparing:journal.preparing(rid,target)
     journal.ready(rid,target,children=0,transaction=False);calls=[]
     journal.commit(rid,target,lambda:calls.append('verified'),lambda _:calls.append('synthetic-send'))
     record=journal.result(rid,{'exit_type':outcome,'wait_status':9 if outcome=='SIGKILL' else None,'pid':target['pid'],'mechanism':'SYNTHETIC_ONLY'})
     self.assertEqual(record['state'],'TERMINATED_ABNORMAL' if outcome=='SIGKILL' else 'OUTCOME_UNKNOWN')
     raw=Path(directory,'fault-control.json').read_bytes()
     self.assertEqual(bool(journal.hold(target)),preparing)
     if outcome=='UNCONFIRMED' or preparing:
      with self.assertRaises(L.Rejected):journal.assert_dispatch_allowed(target)
     else:journal.assert_dispatch_allowed(target)
     self.assertEqual(raw,Path(directory,'fault-control.json').read_bytes());self.assertEqual(calls,['verified','synthetic-send'])
