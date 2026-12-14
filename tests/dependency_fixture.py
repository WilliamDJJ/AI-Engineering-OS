"""Isolated actual Runner/Session/provider/OwnedChild traversal and cadence probe.
All external CLI responses are synthetic fixtures emitted by real owned children.
Timing charges are declared model inputs, never claimed as backend measurements.
"""
import collections,copy,datetime as dt,hashlib,json,os,runpy,selectors,sys,tempfile,time,traceback
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import runner as R,health as H,provider as P,admission as A,domain as D,evolution as E
from bridge.mac_local.local import prepare_preview,TRIGGER,strict_json
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.operations import canary_draft
from bridge.mac_local.fixtures import discussion
from bridge.mac_local.protocol.rendering import canonical_json_bytes as enc,content_sha256 as sha

from types import SimpleNamespace
from comment_fixture import comment, response

@contextmanager
def _finalize(action):
    """Run finalization once and retain both failures in occurrence order."""
    try:
        yield
    except BaseException as primary:
        try:
            action()
        except BaseException as secondary:
            raise BaseExceptionGroup('Cadence fixture and finalization failed',
                                     [primary, secondary]) from None
        raise
    else:
        action()


def _require_cycles(completed, registered):
    if completed != registered:
        raise AssertionError(f'Completed {completed} of {registered} registered cadence cycles')


def run_case(base, *, case='case', cycles=12, domain_cost=.17862745, child_cost=.55, recheck_cost=2.3, late_read_extra=0, guard_controls=False, deeper=False):
 a=SimpleNamespace(case=case,cycles=cycles,domain_cost=domain_cost,child_cost=child_cost,recheck_cost=recheck_cost,late_read_extra=late_read_extra,guard_controls=guard_controls,deeper=deeper,no_success_delay=False)
 BASE=Path(base);SRC=Path(__file__).resolve().parent.parent
 OUT=BASE/a.case;OUT.mkdir(mode=0o700);(OUT/'tmp').mkdir(mode=0o700)
 
 FIXTURE=runpy.run_path(str(SRC/'tests/native_fixture.py'))
 f=FIXTURE['Fixture']()
 with _finalize(f.close):
  return _run_fixture(f,a,BASE,SRC,OUT)

def _run_fixture(f,a,BASE,SRC,OUT):
 real_mono=time.monotonic;real_wall=time.time;real_perf=time.perf_counter;real_sleep=time.sleep
 selector_factory=selectors.DefaultSelector
 real_check=D.Domain.check;real_recheck=A.Admission.recheck
 state={'phase':'SETUP','counts':collections.Counter(),'events':[],'children':[],'samples':[],'ticks':[],'checks':[],'local_wall':collections.defaultdict(float)}
 f.apply();f.reopen()
 # Admit two additional isolated canaries normally, with genuine fixture records.
 # No fault injection and no execution; fake create/assign effects are setup only.
 for index,lane in enumerate(f.config['lanes']):
  rid=f.config['canary_requests'][index]['request_id'];root=Path(lane['root']);tree=OwnedTree(root)
  rel='.ai/frontend/m4-canary-'+('create','assign')[index]+'-discussion.json';tree.write(rel,enc(discussion()))
  canary_draft(f.domain.admission,rid,rel)
  preview=prepare_preview(root,rid,lane['project_id'],human_trigger=TRIGGER,approval_ref='TEST_ONLY')
  binding={'envelope':f.domain.envelope,'request_id':rid,'project_key':lane['key'],'project_id':lane['project_id'],'resource_id':lane['resource_id'],'packet_sha256':preview['packet_sha256'],'spec_sha256':preview['spec_sha256']}
  decision={'source':f.deployment.value['fixture_policy']['source'],'sha256':f.config['authority']['sha256'],'milestones':f.milestone_refs}
  approval=f.domain.admission.authorize('publish',binding,decision)
  f.workflow.admit(lane['key'],preview,f.domain.envelope,approval);f.workflow.publish(rid)
 if a.deeper:
  from test_installed_evolution import InstalledEvolution
  helper=InstalledEvolution();helper.f=f
  f.domain.close();f.domain=None
  helper.advance();f.apply();f.reopen()
 # Capture settled local and fake-remote history before any measured tick.
 def table_rows():return {t:[list(r) for r in f.domain.store.db.execute('SELECT * FROM '+t)] for t in ('projects','requests','effects','events','admission_revisions')}
 before=table_rows();remote_before=copy.deepcopy(f.fake.read());db_before=sha((f.layout.domain_root/'state.sqlite3').read_bytes())
 clock={'mono':1000.,'wall':real_wall()};runner=None;charged=False;late_used=False
 
 def phase():
  scope=H.CURRENT.get();return scope.category if scope else 'OUTSIDE_BUDGET'
 def advance(seconds,poll=False):
  left=seconds
  while left>0:
   step=min(.1,left);clock['mono']+=step;clock['wall']+=step;left-=step
   if poll and H.CURRENT.get():H.CURRENT.get().poll()
 def now():return dt.datetime.fromtimestamp(clock['wall']-.001,dt.timezone.utc).isoformat().replace('+00:00','Z')
 def check(domain,*args,**kwargs):
  label=phase();state['counts'][label+':domain.check']+=1;start=real_perf()
  try:return real_check(domain,*args,**kwargs)
  finally:
   state['local_wall'][label+':domain.check']+=real_perf()-start
   advance(a.domain_cost,poll=bool(H.CURRENT.get()))
 def recheck(permit):
  label=phase();state['counts'][label+':admission.recheck']+=1;start=real_perf()
  try:return real_recheck(permit)
  finally:
   state['local_wall'][label+':admission.recheck_inclusive']+=real_perf()-start
   advance(a.recheck_cost,poll=bool(H.CURRENT.get()))
 
 # Actual subprocess reads one owned response; no CLI/network/auth use.
 child=OUT/'synthetic_response.py';child.write_text("import sys\nwith open(sys.argv[1], 'rb') as response:\n    sys.stdout.buffer.write(response.read())\n")
 sequence=0
 
 def child_call(args,value,category):
  nonlocal sequence,charged,late_used
  sequence+=1;charged=False
  payload=OUT/('response-'+str(sequence)+'.json');payload.write_bytes(enc(value))
  key=' '.join(args[:3]) if args[:2] in (['squad','member'],['project','resource'],['issue','comment']) else ' '.join(args[:2])
  row={'phase':phase(),'category':category,'command':key,'at':clock['mono'],'cost':a.child_cost,'response_sha256':sha(payload.read_bytes())}
  if a.late_read_extra and not late_used and runner and len(state['checks'])>=1 and phase()=='DEPENDENCY' and args[:3]==['project','resource','list']:
   row['cost']+=a.late_read_extra;late_used=True;row['late_extra']=a.late_read_extra
  state['events'].append(row);state['counts'][row['phase']+':'+key]+=1
  state['current_child']=row
  try:
   result=P.OwnedChild(f.domain).run([sys.executable,'-I','-B',str(child),str(payload)],f.base,category=category)
   row.update(end=clock['mono'],returncode=result[0]);return result
  except BaseException as e:
   row.update(end=clock['mono'],error=type(e).__name__+': '+str(e));raise
  finally:state.pop('current_child',None)
 
 class TimedSelector:
  def __init__(self):self.inner=selector_factory();self.charged=False
  def select(self,timeout=None):
   if not self.charged and 'current_child' in state:
    self.charged=True;advance(state['current_child']['cost'],poll=True)
   return self.inner.select(timeout)
  def __getattr__(self,name):return getattr(self.inner,name)
 
 original_fake=f.fake
 class Transport:
  production=False
  actor=original_fake.actor
  def call(self,args):
   if args[:2] not in (['squad','get'],['squad','member'],['agent','get'],['project','resource']):raise AssertionError('Measurement attempted an effect/unexpected endpoint: '+repr(args))
   value,err=original_fake.call(args);assert not err
   return P.decode_cli_result(*child_call(args,value,'PROVIDER_READ'))
 transport=Transport();f.provider.transport=transport
 # Use real bounded NativeEvidenceReader parsers with synthetic response boundary.
 # production=False preserves isolated admission. Native-only source-run lookups
 # are separately counted as a known unmodelled addition, not silently accepted.
 reader=object.__new__(A.NativeEvidenceReader);reader.production=False;reader.deployment=f.deployment
 reader.profile_args=[];reader.executable=Path(sys.executable);reader.sha=sha(reader.executable.read_bytes());reader.cwd=OwnedTree(f.base/'private-service')
 rows={key:comment(value) for key,value in copy.deepcopy(f.reader.rows).items()}
 import uuid
 runs=[]
 for row in rows.values():
  row['source_task_id']=str(uuid.uuid4())
  runs.append({'id':row['source_task_id'],'agent_id':f.deployment.binding('reviewer'),'issue_id':f.deployment.binding('coordination_issue'),'runtime_id':f.deployment.binding('runtime'),'status':'completed'})
 def read(args,limit):
  if '--thread' in args:
   cid=args[args.index('--thread')+1];value=json.loads(response(args,rows.values())[1]);command=['issue','comment','list',cid]
  else:
   assert 'runs' in args,args
   value=copy.deepcopy(runs);command=['issue','runs']
  return child_call(command,value,'ADMISSION_READ')
 reader._read=read
 if a.deeper:
  original_comment=reader.comment
  def comment_with_run(ref):
   row=original_comment(ref);reader.verify_review_run(row);return row
  reader.comment=comment_with_run
 f.domain.admission.reader=reader;f.reader=reader
 orig_status=R.Runner._status;orig_tick=R.Runner.evolved_tick;orig_complete=H.Session.complete
 
 def status(r,errors,idle):
  s=orig_status(r,errors,idle);judgment=H.assess(s)
  state['samples'].append({'at':clock['mono'],'phase':phase(),'last_success':r.health.success,'check':dict(r.health.check),'operation':copy.deepcopy(r.health.operation),'assessment':judgment,'held':s['held'],'unknown':s['unknown']})
  return s
 
 def complete(session):
  orig_complete(session);state['checks'].append({'start':session.check['start_mono'],'end':session.success,'duration':session.success-session.check['start_mono']})
 def tick(r):
  start=clock['mono'];counter=state['counts'].copy();result=orig_tick(r)
  state['ticks'].append({'start':start,'end':clock['mono'],'duration':clock['mono']-start,'next_retry':r.next_retry,'error':r.last_error,'counts':dict(state['counts']-counter)})
  return result
 spawn=P.subprocess.Popen
 def tracked(*args,**kwargs):
  cp=spawn(*args,**kwargs);state['children'].append(cp);return cp
 
 # A failing serve call does not return a cycle count. Individual tick records
 # still describe the work observed before the failure.
 completed=None
 caught=None
 result={}
 def record():
  children=[{'pid':p.pid,'returncode':p.returncode,'stdout_closed':p.stdout.closed,'stderr_closed':p.stderr.closed} for p in state['children']]
  for cp in state['children']:assert cp.returncode is not None
  preservation={'tables_unchanged':table_rows()==before,'remote_effects_unchanged':f.fake.read()==remote_before,'db_bytes_unchanged':sha((f.layout.domain_root/'state.sqlite3').read_bytes())==db_before,'owned_children':getattr(f.domain,'owned_children',0)}
  counts={t:len(v) for t,v in before.items()}
  unhealthy=[r for r in state['samples'] if r['last_success'] is not None and not r['assessment']['healthy']]
  result.update({'case':a.case,'scope':'ISOLATED_APFS_SYNTHETIC_CLOCK_AND_PROVIDER','registered_cycles':a.cycles,'completed_cycles':completed,'verified_entry':getattr(sys,'_aieb_verified_entry',None),'input_timing':vars(a),'fixture_counts':counts,'counts':dict(state['counts']),'local_real_seconds_inclusive':dict(state['local_wall']),'checks':state['checks'],'ticks':state['ticks'],'events':state['events'],'samples':state['samples'],'unhealthy_after_first_success':unhealthy,'children':children,'preservation':preservation,'error':caught,'guard_controls':state.get('guard_controls',[]),'qualification':'Deeper case additionally executes the real completed-Reviewer run parser on each fixture comment through synthetic read transport. No production mode or review claim. Synthetic UTC sample is 1ms behind the virtual clock to avoid rounding a same-instant timestamp into its future. TEST_ONLY schema3 enrolled fixture with real local/remote-data validators; no production installation verification or native reviewer-run reads; declared timing charges are synthetic and raw local timings are fixture-only.'})
  (OUT/'result.json').write_text(json.dumps(result,indent=2)+'\n')
  assert all(p['returncode']==0 and p['stdout_closed'] and p['stderr_closed'] for p in children)
  assert all(preservation[k] for k in ('tables_unchanged','remote_effects_unchanged','db_bytes_unchanged'))
 with _finalize(record):
  try:
   with ExitStack() as stack:
    for obj,name,fn in [(time,'monotonic',lambda:clock['mono']),(time,'time',lambda:clock['wall']),(time,'sleep',lambda s:advance(s)),(R,'now',now),(H,'now',now),(D.Domain,'check',check),(A.Admission,'recheck',recheck),(selectors,'DefaultSelector',TimedSelector),(R.Runner,'_status',status),(R.Runner,'evolved_tick',tick),(H.Session,'complete',complete),(P.subprocess,'Popen',tracked)]:stack.enter_context(patch.object(obj,name,fn))
    runner=R.Runner(f.domain,f.workflow);runner.process_start='SYNTHETIC_PROCESS';runner.boot_identity='SYNTHETIC_BOOT'
    if a.no_success_delay:
     completed=0
     # Causal intervention only: bypass healthy post-core delay in this isolated
     # driver. Original Runner.tick/evolved_tick and all validators remain real.
     # This is not an implementation or production scheduler acceptance.
     for _ in range(a.cycles):
      runner.tick();completed+=1
      if runner.last_error is None and clock['mono']-runner.last_health>=5:runner.next_retry=clock['mono']
      else:advance(5)
    else:completed=runner.serve(interval=5,samples=a.cycles)
    _require_cycles(completed,a.cycles)
    if a.guard_controls:
     controls=[]
     def guard_pair(name):
      before_calls=len(state['events']);row={'name':name,'guards':[]}
      for call in [f.workflow.before_effect,lambda:f.provider._call(['issue','create'])]:
       try:call();row['guards'].append('UNEXPECTED_ALLOWED')
       except (H.HealthFailure,A.GateClosed,R.DispatchStopped) as e:row['guards'].append(getattr(e,'code',str(e)))
      row['provider_effect_calls']=sum(x['category']=='PROVIDER_EFFECT' for x in state['events'][before_calls:]);controls.append(row)
      assert all(x!='UNEXPECTED_ALLOWED' for x in row['guards']) and row['provider_effect_calls']==0
     runner.health.begin();guard_pair('INCOMPLETE_dependency')
     runner.health.complete();runner.last_health=runner.health.success;runner.health_at=runner.health.success_at
     for _ in range(460):advance(.1);runner.health.guard()
     guard_pair('STALE_dependency_46_seconds')
     runner.stop();guard_pair('STOPPING')
     state['guard_controls']=controls
  except BaseException as error:
   caught={'type':type(error).__name__,'traceback':''.join(traceback.format_exception(error))}
   raise
 return result
