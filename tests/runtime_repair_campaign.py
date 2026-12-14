"""One registered predecessor; named negative derivatives; no full recovery."""
from pathlib import Path
import contextlib,copy,fcntl,hashlib,json,os,sqlite3,subprocess,sys,time,traceback
reg=json.loads(Path(sys.argv[1]).read_bytes());C=Path(reg['evidence_root'])
for p,h in reg['sources'].items():assert hashlib.sha256(Path(p).read_bytes()).hexdigest()==h
sys.path[:0]=[str(C/'source/tests'),str(C/'tests')]
from child_observer import install_child_observer
install_child_observer(C,reg['fixture'],'repair campaign')
from runtime_repair_support import Harness
from bridge.mac_local import installation as I,evolution as E,maintenance_admission as M,runtime_boundary as RB,fs_identity as F
from bridge.mac_local.fault_control import Journal as FaultJournal
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.health import CURRENT,budget
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode
I.require_entry();h=Harness(reg,C);primary=None;committed=None;retained=[]
derivatives=C/'derivatives';derivatives.mkdir()
oldraw=h.oldpath.read_bytes();db=h.root/'state.sqlite3';dbident=F.persistent(db)
control=h.root/'fault-control.json';original_control=control.read_bytes() if control.exists() else None
def restore_control(name):
 if control.exists():(derivatives/(name+'-control.json')).write_bytes(control.read_bytes())
 if original_control is None:
  if control.exists():control.unlink()
 else:control.write_bytes(original_control)
def delayed(n):
 active=CURRENT.get();time.sleep(max(0,active.deadline-time.monotonic())+.01)
def case(name):
 result=h.config(name,installation);retained.append({'name':name,'config':result[0],'source_review':str(result[1]),'scope':result[2]})
 return result
def assert_zero():assert h.state()['bootouts']==0
def fresh_process(name,cfg,verb,ref):
 rows=h.reader.rows;path=C/(name+'-input.json')
 value={**reg,'config':cfg['config_path'],'verb':verb,'review':str(ref) if ref else None,'native_rows':rows,'name':name}
 path.write_bytes(encode(value));script=C/'tests/reentry.py';boot=Path(cfg['installation']['package_root'])/'mac_local/data/entry/bootstrap.py'
 argv=[cfg['installation']['interpreter'],'-I','-B','-S',str(boot),'run-script','--path',str(script),'--sha256',hashlib.sha256(script.read_bytes()).hexdigest(),str(path)]
 (C/(name+'-command-intent.json')).write_bytes(encode({'argv':argv,'input_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'timeout':35,'source':reg['sources']}))
 started=time.monotonic();p=h.original['ps'](argv,capture_output=True,timeout=35)
 (C/(name+'.stdout')).write_bytes(p.stdout);(C/(name+'.stderr')).write_bytes(p.stderr)
 row={'case':name,'entry':'FRESH_INSTALLED_PROCESS','argv':argv,'exit':p.returncode,'elapsed':time.monotonic()-started}
 h.rows.append(row);h.save();assert p.returncode==0,(name,p.stderr.decode())
 return json.loads((C/(name+'-result.json')).read_bytes())
try:
 h.statepath.write_bytes(encode({'loaded':True,'pid':424242,'bootouts':0,'lose_response':True}))
 with budget(seconds=35):
  with FaultJournal(OwnedTree(h.root)).locked():pass
 installation=I.record(wheel_sha256=reg['release']['wheel']['sha256'],release_manifest=Path(reg['release']['manifest']['path']))
 assert installation['base_prefix']==reg['runtime']
 # Actual separate old public CLI refuses invalid source; never execute its runner.
 oldargv=[h.old['installation']['interpreter'],'-I','-B','-S',str(Path(h.old['installation']['package_root'])/'mac_local/data/entry/bootstrap.py'),'service','diagnose','--config',str(h.oldpath)]
 cp=h.original['ps'](oldargv,capture_output=True,timeout=35)
 h.rows.append({'case':'old-installed-refusal','entry':'SEPARATE_OLD_CLI','argv':oldargv,'exit':cp.returncode,'stdout':cp.stdout.decode(),'stderr':cp.stderr.decode()});h.save()
 assert cp.returncode==2 and b'Base runtime dependency changed' in cp.stderr
 cfg,ref,scope=case('positive')
 diagnosis=h.invoke('public-parent35-positive-PID',cfg,'diagnose-predecessor',ref)
 assert diagnosis['before']['status']['pid']==424242 and h.ps_count==1
 assert h.first_reads[0]['deadline']-h.first_reads[0]['started']<=35
 h.set_state(pid=None);h.invoke('loaded-no-PID-refusal',cfg,'prepare',expected=2,reason='conclusively stopped');h.set_state(pid=424242)
 # Each deadline negative has its own prospective candidate namespace; no stop.
 for name,n in [('expiry-before-intent',2),('expiry-before-effect',3)]:
  c,r,sc=case(name);h.hooks={'ps':lambda count,n=n:delayed(count) if count==n else None}
  h.invoke(name,c,'contain-predecessor',r,expected=2,reason='CHECK_TIMEOUT',shorter=1.5);h.hooks={}
  base=h.root/('containment/installed-'+E.digest(sc))
  assert (base/'intent.json').exists()==(n==3);assert not (base/'result.json').exists();assert_zero()
  assert h.external[-1]['returned']>=h.external[-1]['deadline']
 # Cancellation and PREPARING inserted by actual journal calls at finite waits.
 for name,hook,which in [('cancel-during-platform-before-intent','cancel',2),('preparing-during-platform-before-effect','begin',3),('cancel-during-native-review','cancel',0)]:
  c,r,sc=case(name)
  def insert(hook=hook):
   h.cancel() if hook=='cancel' else h.begin(reg['negative_maintenance_id'])
  h.hooks={'native':insert} if which==0 else {'print':lambda n,which=which:insert() if n==which else None}
  try:h.invoke(name,c,'contain-predecessor',r,expected=2,reason='Maintenance preparation retained')
  finally:h.hooks={};restore_control(name)
  assert_zero()
 # Real contention on each lock, no mocked admission predicates.
 for lock in ('service-control.lock','runner.lock','fault-control.lock'):
  c,r,sc=case('busy-'+lock)
  with F.opened(h.root/lock) as fd:
   fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
   h.invoke('busy-'+lock,c,'contain-predecessor',r,expected=2)
  assert_zero()
 c,r,sc=case('wrong-review');saved=copy.deepcopy(h.reader.rows);rid=E.read(r)['comment_id'];h.reader.rows[rid]['author_id']=h.dep.binding('builder')
 try:h.invoke('wrong-source-review',c,'contain-predecessor',r,expected=2,reason='author mismatch')
 finally:h.reader.rows=saved
 h.invoke('missing-source-review',c,'contain-predecessor',expected=2,reason='review required')
 ownerpath=h.root/'service-owner.json';savedpath=h.root/'service-owner.preserved';raw=ownerpath.read_bytes();ownerpath.rename(savedpath);ownerpath.write_bytes(raw)
 try:h.invoke('owner-same-byte-replacement',cfg,'contain-predecessor',ref,expected=2)
 finally:ownerpath.unlink();savedpath.rename(ownerpath)
 for name,change in [('wrong-platform-argv',lambda v:v.update(arguments=['foreign'])),('wrong-platform-program',lambda v:v.update(program='/foreign/python')),('wrong-platform-plist',lambda v:v.update(plist_path='/foreign/owner.plist'))]:
  h.hooks={'status':change}
  try:h.invoke(name,cfg,'contain-predecessor',ref,expected=2)
  finally:h.hooks={}
  assert_zero()
 # Ordinary prepare must reject maintenance inserted in its platform wait.
 h.set_state(loaded=False)
 c,r,sc=case('ordinary-prepare-cancel')
 h.hooks={'print':lambda n:h.cancel() if n==1 else None}
 try:h.invoke('ordinary-prepare-post-wait-cancel',c,'prepare',expected=2,reason='Maintenance preparation retained')
 finally:h.hooks={};restore_control('ordinary-prepare-post-wait-cancel')
 assert not Path(c['evolution_plan']).exists()
 # Explicit held/cancelled/expired preparation and shared dispatch admission.
 h.begin(reg['negative_maintenance_id']);base_control=E.read(control)
 for state in ('HELD','CANCELLED','EXPIRED'):
  value=copy.deepcopy(base_control)
  with budget(seconds=35):
   if state=='EXPIRED':value[M.KEY]['scope']['expires_at']=int(time.time()*1000)-1
   else:h.journal().transition(value[M.KEY],state)
   M.validate(value[M.KEY])
  control.write_bytes(encode(value))
  c,r,sc=case('preparation-'+state)
  h.invoke('preparation-'+state,c,'prepare',expected=2,reason='Maintenance preparation retained')
  with budget(seconds=35):
   try:FaultJournal(OwnedTree(h.root)).assert_dispatch_allowed()
   except Exception as error:assert 'Maintenance preparation retained' in str(error)
   else:raise AssertionError('Shared dispatch admitted retained preparation')
 restore_control('preparation-variants')
 # Negative ordinary commits use separate configs/plan IDs and roll back.
 for name,where in [('ordinary-apply-native-cancel','native'),('ordinary-commit-cancel','transaction'),('ordinary-commit-expiry','expiry')]:
  c,r,sc=case(name);plan=h.invoke(name+'-prepare',c,'prepare')
  rr=h.reader.add('AIEB-INSTALL-EVOLUTION-V1',E.review_binding(c,plan,deployment=h.dep));c['review']=rr;Path(c['config_path']).write_bytes(encode(c));rp=Path(c['config_path']).parent/'final-review.json';rp.write_bytes(encode(rr))
  before=E.snapshot(h.root,c['identity_contract'],deployment=h.dep)
  if where=='native':h.hooks={'native':h.cancel}
  elif where=='transaction':h.hooks={'checkpoint':lambda point:h.cancel() if point=='transaction' else None}
  else:h.hooks={'checkpoint':lambda point:delayed(0) if point=='transaction' else None}
  try:h.invoke(name,c,'apply',rp,expected=2,reason='CHECK_TIMEOUT' if where=='expiry' else 'Maintenance preparation retained',shorter=2 if where=='expiry' else None)
  finally:h.hooks={};restore_control(name)
  after=E.snapshot(h.root,c['identity_contract'],deployment=h.dep)
  assert before['tables']==after['tables'];assert_zero()
 # Same-object DB corruption; only the positive containment owns the one stop.
 h.set_state(loaded=True)
 assert not any(Path(str(db)+suffix).exists() for suffix in ('-wal','-journal'))
 database=db.read_bytes();(C/'db-derivative-original.bytes').write_bytes(database)
 corrupt=b'FINITE_CORRUPTION'+database[17:];db.write_bytes(corrupt);assert F.persistent(db)==dbident
 h.set_state(loaded=False);h.invoke('same-object-DB-corruption-prepare',cfg,'prepare',expected=2,reason='database');h.set_state(loaded=True)
 h.invoke('same-object-DB-corruption-diagnose',cfg,'diagnose-predecessor',ref)
 h.invoke('one-stop-response-loss',cfg,'contain-predecessor',ref,expected=2,reason='FINITE_STOP_RESPONSE_LOST')
 assert h.state()['bootouts']==1 and not h.state()['loaded'] and db.read_bytes()==corrupt
 base=h.root/('containment/installed-'+E.digest(scope));intentraw=(base/'intent.json').read_bytes();assert not (base/'result.json').exists()
 stopped=fresh_process('fresh-stop-reconciliation',cfg,'contain-predecessor',ref)
 assert stopped['effect']['disposition']=='RECONCILED_ABSENCE' and stopped['effect']['returncode'] is None
 assert h.state()['bootouts']==1 and (base/'intent.json').read_bytes()==intentraw and db.read_bytes()==corrupt
 db.write_bytes(database);assert F.persistent(db)==dbident
 # Persisted-record negatives exercise byte companions and semantic grammar.
 original={p.name:p.read_bytes() for p in base.iterdir() if p.is_file()}
 mutations=[]
 for field in ('application_control_success','business_admitted','old_runtime_restart_permit'):
  mutations.extend([(kind+'-'+field,kind,lambda v,f=field:v.update({f:True}),True) for kind in ('intent','result')])
 mutations += [('intent-original-observation','intent',lambda v:v['before']['status'].update(arguments=['foreign']),True),('intent-changed-bytes','intent',lambda v:v['before']['status'].update(pid=None),False),('result-kind','result',lambda v:v.update(kind='BUSINESS_SUCCESS'),True),('result-label','result',lambda v:v.update(label='foreign'),True),('result-effect','result',lambda v:v['effect'].update(returncode=0),True),('result-after','result',lambda v:v['after']['status'].update(absent=False),True),('result-before','result',lambda v:v['before']['status'].update(pid=None),True),('result-partial','result',lambda v:v.pop('business_admitted'),True)]
 for name,kind,change,rehash in mutations:
  v=json.loads(original[kind+'.json']);change(v);(base/(kind+'.json')).write_bytes(encode(v))
  if rehash:(base/(kind+'-proof.json')).write_bytes(encode({'schema':1,'kind':'CONTAINMENT_RECORD_BYTES','sha256':E.digest(v)}))
  (derivatives/(name+'.json')).write_bytes(encode(v))
  try:h.invoke(name,cfg,'contain-predecessor',ref,expected=2)
  finally:
   for n,raw in original.items():(base/n).write_bytes(raw)
  assert h.state()['bootouts']==1
 saved=(base/'intent-proof.json').read_bytes();(base/'intent-proof.json').unlink()
 try:h.invoke('partial-intent-publication',cfg,'contain-predecessor',ref,expected=2)
 finally:(base/'intent-proof.json').write_bytes(saved)
 same=h.invoke('unchanged-record-reopen',cfg,'contain-predecessor',ref);assert same==stopped
 # Final positive plan and exactly one successor commit; publication lock observed.
 realwrite=OwnedTree.write;publications=[]
 def observed_write(tree,relative,data,*a,**kw):
  if str(tree.path(relative))==cfg['evolution_plan']:
   h.assert_lock('fault-control.lock');h.assert_lock('runner.lock');publications.append(relative)
  return realwrite(tree,relative,data,*a,**kw)
 OwnedTree.write=observed_write
 try:plan=h.invoke('positive-prepare',cfg,'prepare')
 finally:OwnedTree.write=realwrite
 assert publications
 rr=h.reader.add('AIEB-INSTALL-EVOLUTION-V1',E.review_binding(cfg,plan,deployment=h.dep));cfg['review']=rr;Path(cfg['config_path']).write_bytes(encode(cfg));rp=Path(cfg['config_path']).parent/'final-review.json';rp.write_bytes(encode(rr))
 h.invoke('missing-final-review',cfg,'apply',expected=2,reason='Genuine review reference')
 saved=h.reader.rows[rr['comment_id']]['content'];h.reader.rows[rr['comment_id']]['content']+='changed'
 try:h.invoke('mismatched-final-review',cfg,'apply',rp,expected=2,reason='bytes mismatch')
 finally:h.reader.rows[rr['comment_id']]['content']=saved
 before=E.snapshot(h.root,cfg['identity_contract'],deployment=h.dep)
 committed=h.invoke('positive-preserving-apply',cfg,'apply',rp);assert committed['committed']
 reopen=fresh_process('fresh-successor-reentry',cfg,'apply',rp);assert reopen==committed
 status=fresh_process('fresh-successor-inspect',cfg,'inspect',None);assert status['revision']==6
 after=E.snapshot(h.root,cfg['identity_contract'],deployment=h.dep)
 for table in ('projects','requests','effects'):assert before['tables'][table]==after['tables'][table]
 assert before['tables']['admission_revisions']==after['tables']['admission_revisions'][:-1]
 assert len(after['tables']['admission_revisions'])==len(before['tables']['admission_revisions'])+1
 assert h.oldpath.read_bytes()==oldraw and F.persistent(db)==dbident and h.state()['bootouts']==1
 result={'result':'PASS_SCOPED_REPAIR','rows':h.rows,'before':before,'after':after,'committed':committed,'plan_operation':plan['operation_id'],'successor':cfg,'containment':stopped,'finite_platform':h.state(),'external_observations':h.external,'cases':retained,'genuine_effects':0}
except BaseException as e:
 primary={'error':repr(e),'traceback':traceback.format_exc()}
 result={'result':'FAILED_RETAINED_SAME_SPECIMEN','rows':h.rows,'primary':primary,'committed':committed,'finite_platform':h.state() if h.statepath.exists() else None,'cases':retained,'genuine_effects':0}
finally:
 h.close();(C/'matrix-result.json').write_bytes(encode(result))
print(json.dumps({'result':result['result'],'cases':len(h.rows),'primary':primary}))
if primary:raise SystemExit(1)
