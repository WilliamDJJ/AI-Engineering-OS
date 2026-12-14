"""Actual installed parser/CLI/owned child; synthetic server only.

Child implements the existing isolated setup fixture behind the real argv boundary.
Only task_context is substituted for member apply positives, never real credentials.
"""
import contextlib,copy,inspect,io,json,sys,tempfile,unittest,uuid
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import desktop as D,desktop_setup as S
from bridge.mac_local.local import Rejected
from test_desktop_setup import Fake,ProvisionFake
class WorkspaceEntries(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='aieb-workspace-');self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve();self.tool=self.root/'multica';self.project=self.root/'project';self.project.mkdir()
  f=ProvisionFake();self.w,self.r,self.sid=f.workspace,f.runtime,f.squad
  # Existing four roles are all already concurrency1: recommended is an empty diff.
  for a in f.agents.values():a['max_concurrent_tasks']=1
  self.save(vars(f))
  header='#!'+sys.executable+'\nimport sys,json,uuid,copy\nfrom pathlib import Path\nfrom types import SimpleNamespace\nS=SimpleNamespace(ROLES='+repr(S.ROLES)+')\n'
  child=r'''
p=Path(__file__).with_name('state.json');s=json.loads(p.read_text());f=object.__new__(ProvisionFake);f.__dict__.update(s);a=sys.argv[1:]
with p.with_name('calls.jsonl').open('a') as log:log.write(json.dumps(a)+'\n')
if a==['--version']:print('multica version 0.5.3');raise SystemExit()
for k in ('--profile','--workspace-id'):
 if k in a:
  i=a.index(k);v=a[i+1];a=a[:i]+a[i+2:]
  if k=='--workspace-id':w=v
assert a[-2:]==['--output','json'];a=a[:-2]
if a==['daemon','status']:
 out=f.call(a);out['cli_version']='0.6.1';out['workspaces']=s.get('workspaces',out['workspaces']);print(json.dumps(out));raise SystemExit()
if 'w' not in globals() or w!=f.workspace:print('workspace_id required',file=sys.stderr);raise SystemExit(5)
if s.get('transport_failure'):raise SystemExit(7)
try:
 if a==['squad','list']:out=[{'id':f.squad,'workspace_id':f.workspace,'name':'Existing'}]+list(f.squads.values())
 else:out=f.call(a)
 if s.get('foreign')==a[:2]:
  if isinstance(out,list):out=[{**row,'workspace_id':str(uuid.uuid4())} for row in out]
  else:out={**out,'workspace_id':str(uuid.uuid4())}
 print(json.dumps(out))
finally:p.write_text(json.dumps(vars(f)))
'''
  self.tool.write_text(header+inspect.getsource(Fake)+inspect.getsource(ProvisionFake)+child);self.tool.chmod(0o700)
 def save(self,s):self.state=s;(self.root/'state.json').write_text(json.dumps(s))
 def current(self):return json.loads((self.root/'state.json').read_text())
 def entry(self,verb,*args,rc=0):
  out,err=io.StringIO(),io.StringIO()
  with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):actual=D.main([verb,'--cli',str(self.tool),*map(str,args)])
  self.assertEqual(actual,rc,(out.getvalue(),err.getvalue()));return json.loads(out.getvalue() if rc==0 else err.getvalue())
 def proposal(self,mode='reuse'):return self.entry('setup-propose','--squad',self.sid,'--mode',mode)
 def apply(self,p,rc=0):
  f=self.root/'input.json';f.write_text(json.dumps(p['proposal']));return self.entry('setup-apply','--input',f,'--confirm-sha',p['sha256'],'--root',self.project,rc=rc)
 def writes(self):
  s=self.current();return s['writes']+[a for a in s['calls'] if a[:2]==['agent','update']]
 def test_discovery_real_serialization_single_workspace(self):
  v=self.entry('environment');self.assertEqual(v['workspace_state'],'SELECTED');self.assertEqual(v['workspace_id'],self.w);self.assertEqual(v['inventory_state'],'AVAILABLE');self.assertEqual(len(v['squads']),1);self.assertEqual(v['daemon_version'],'0.6.1')
  for line in (self.root/'calls.jsonl').read_text().splitlines():
   a=json.loads(line)
   if a!=['--version'] and a[:2]!=['daemon','status']:self.assertEqual(a[:2],['--workspace-id',self.w])
  self.assertEqual(self.writes(),[])
 def test_explicit_profile_and_workspace_serialized_together(self):
  with patch.object(S,'task_context',return_value=False):
   v=self.entry('environment','--profile','synthetic.example.test','--workspace-id',self.w)
  self.assertEqual(v['authentication'],'CONFIGURED_CLI_READ_SUCCEEDED')
  for line in (self.root/'calls.jsonl').read_text().splitlines():
   a=json.loads(line)
   if 'squad' in a or 'runtime' in a:self.assertEqual(a[:4],['--profile','synthetic.example.test','--workspace-id',self.w])
  self.assertEqual(self.writes(),[])
 def test_ambiguous_choice_then_explicit_selection_and_foreign_reject(self):
  self.state['workspaces']=[{'id':self.w,'runtimes':[self.r]},{'id':str(uuid.uuid4()),'runtimes':[str(uuid.uuid4())]}];self.save(self.state)
  v=self.entry('environment');self.assertEqual(v['workspace_state'],'SELECTION_REQUIRED');self.assertEqual(v['authentication'],'NOT_CHECKED');self.assertEqual(v['squads'],[])
  self.assertEqual(self.entry('environment','--workspace-id',self.w)['inventory_state'],'AVAILABLE')
  self.assertEqual(self.entry('environment','--workspace-id',str(uuid.uuid4()))['workspace_state'],'FOREIGN_OR_STALE_WORKSPACE')
  self.entry('setup-propose','--squad',self.sid,'--mode','reuse',rc=2);self.assertEqual(self.writes(),[])
 def test_missing_duplicate_and_ambiguous_runtime_binding(self):
  for ws in ([],[{'id':self.w,'runtimes':[]}],[{'id':self.w,'runtimes':[self.r,self.r]}],[{'id':self.w,'runtimes':[self.r]},{'id':str(uuid.uuid4()),'runtimes':[self.r]}]):
   with self.subTest(ws=ws):self.state['workspaces']=ws;self.save(self.state);v=self.entry('environment');self.assertNotEqual(v['workspace_state'],'SELECTED');self.assertEqual(v['authentication'],'NOT_CHECKED')
 def test_transport_failure_not_mislabeled_credentials(self):
  self.state['transport_failure']=True;self.save(self.state);v=self.entry('environment');self.assertEqual(v['workspace_state'],'SELECTED');self.assertEqual(v['authentication'],'UNVERIFIED_TRANSPORT_FAILURE');self.assertEqual(v['inventory_state'],'UNAVAILABLE')
 def test_foreign_inventory_role_and_runtime_reject(self):
  for command in (['squad','list'],['agent','get'],['runtime','get']):
   self.state['foreign']=command;self.save(self.state)
   if command==['squad','list']:self.assertEqual(self.entry('environment')['inventory_state'],'REJECTED_OR_UNAVAILABLE')
   elif command==['runtime','get']:self.entry('setup-create-propose','--root',self.project,'--runtime',self.r,'--name','New',rc=2)
   else:self.entry('setup-propose','--squad',self.sid,'--mode','reuse',rc=2)
  self.assertEqual(self.writes(),[])
 def test_reuse_and_recommended_empty_diff_apply_reentry(self):
  with patch.object(S,'task_context',return_value=False):
   for mode in ('reuse','recommended'):
    p=self.proposal(mode);self.assertEqual(p['proposal']['scope'],{'workspace_id':self.w,'runtime_ids':[self.r]});self.assertEqual(p['proposal']['changes'],[]);self.assertEqual(self.apply(p)['state'],'CONFIRMED');self.assertEqual(self.apply(p)['state'],'RECONCILED')
  self.assertEqual(self.writes(),[])
 def test_changed_scope_after_intent_rejects_without_rewrite(self):
  with patch.object(S,'task_context',return_value=False):
   p=self.proposal();self.apply(p);intent=next(self.project.rglob('intent.json'));raw=intent.read_bytes()
   s=self.current();s['workspaces']=[{'id':self.w,'runtimes':[self.r,str(uuid.uuid4())]}];self.save(s);self.apply(p,rc=2);self.assertEqual(intent.read_bytes(),raw)
  self.assertEqual(self.writes(),[])
 def test_mid_operation_change_and_legacy_intent_hold(self):
  cli=S.CLI(self.tool);p=S.propose(cli,self.sid,'reuse');s=self.current();s['workspaces']=[{'id':self.w,'runtimes':[self.r,str(uuid.uuid4())]}];self.save(s)
  with self.assertRaises(Rejected):cli.call(['squad','get',self.sid])
  p['proposal']['schema']=1;p['proposal'].pop('scope');p['sha256']=S.digest(p['proposal']);old=self.project/'retained-legacy-intent.json';old.write_text(json.dumps(p));raw=old.read_bytes()
  with patch.object(S,'task_context',return_value=False):self.apply(p,rc=2)
  self.assertEqual(old.read_bytes(),raw);self.assertEqual(self.writes(),[])
 def test_task_denial_before_child_or_journal(self):
  with patch.object(S,'task_context',return_value=True):
   self.entry('environment','--profile','synthetic.example.test',rc=2);self.assertFalse((self.root/'calls.jsonl').exists());p=self.proposal();self.apply(p,rc=2);self.assertFalse((self.project/'.ai').exists())
  self.assertEqual(self.writes(),[])
 def test_creation_all_calls_scope_bound_and_exact_reentry(self):
  with patch.object(S,'task_context',return_value=False):
   p=self.entry('setup-create-propose','--root',self.project,'--runtime',self.r,'--name','New roles','--model','synthetic');self.assertEqual(p['proposal']['scope']['workspace_id'],self.w)
   first=self.apply(p);self.assertEqual(first['state'],'CONFIRMED');self.assertEqual(first['business_effects'],0);self.assertEqual(first['new_runs'],0);self.assertEqual(len(self.writes()),8);self.assertEqual(self.apply(p),first);self.assertEqual(len(self.writes()),8)
  for line in (self.root/'calls.jsonl').read_text().splitlines():
   a=json.loads(line)
   if a[:2]!=['daemon','status']:self.assertEqual(a[:2],['--workspace-id',self.w])
 def test_lost_update_and_creation_hold_no_repost(self):
  with patch.object(S,'task_context',return_value=False):
   for a in self.state['agents'].values():a['max_concurrent_tasks']=2
   self.save(self.state);p=self.proposal('recommended');s=self.current();s['fail_after']=True;self.save(s);self.apply(p,rc=2);self.assertEqual(len(self.writes()),1)
   s=self.current();s['fail_after']=False;self.save(s);self.apply(p,rc=2);self.assertEqual(len(self.writes()),1)
   p=self.entry('setup-create-propose','--root',self.project,'--runtime',self.r,'--name','Lost creation');s=self.current();s['cut']=['agent','create'];self.save(s);self.apply(p,rc=2);self.assertEqual(len(self.writes()),2)
   s=self.current();s['cut']=None;self.save(s);self.apply(p,rc=2);self.assertEqual(len(self.writes()),2)
 def test_result_write_interruption_then_readonly_reconciliation(self):
  with patch.object(S,'task_context',return_value=False):
   p=self.proposal();write=S.Tree.write
   def cut(tree,rel,raw,*a,**kw):
    if rel.endswith('/result.json'):raise InterruptedError('isolated result cut')
    return write(tree,rel,raw,*a,**kw)
   with patch.object(S.Tree,'write',cut):self.apply(p,rc=2)
   self.assertEqual(self.apply(p)['state'],'RECONCILED');self.assertEqual(self.writes(),[])
if __name__=='__main__':unittest.main()
