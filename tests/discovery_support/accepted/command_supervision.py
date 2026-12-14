"""Fallible operation half of the fixed owner/operation/command graph.

Only owner_entry starts processes. Every supported run occurs in its operation
child. Direct uncontained use refuses. Error owners retain objects before wire
projection; independent owner cutoff covers even a caught alarm or blocked close.
"""
import base64,hashlib,json,os,select,selectors,signal,sys,time
from pathlib import Path
from . import broker_context as BC
from .safe_errors import Owner

LAST=None

def file_io(path,mode,action,rows=None):
 local=Owner();slots=Releases(local);value=None
 try:
  f=slots.own(str(path),Path(path).open(mode),lambda x:x.close());value=action(f)
 except BaseException as error:local.capture('file_operation',error)
 finally:slots.all()
 if rows is not None:rows.extend(slots.rows)
 local.raise_original();return value

def pin(r):
 b=file_io(r['path'],'rb',lambda f:f.read(r['size']+1))
 if len(b)!=r['size'] or hashlib.sha256(b).hexdigest()!=r['sha256']:raise ValueError('PIN_MISMATCH')
def block():
 signal.signal(signal.SIGTERM,lambda *unused:None)
 print('BLOCKED_BOUNDARY',flush=True)
 # A registered adversarial operation that consumes any cooperative alarm.
 while True:
  try:time.sleep(.02)
  except BaseException:pass
class Releases:
 def __init__(self,errors):self.errors=errors;self.slots=[];self.rows=[]
 def own(self,name,value,close):
  row={'name':name,'state':'OWNED','attempts':0};self.rows.append(row);slot=[value,close,row];self.slots.append(slot);return value
 def release(self,slot):
  value,close,row=slot
  if value is None:return
  slot[0]=None;row['state']='RELEASE_ATTEMPTED';row['attempts']+=1
  try:close(value);row['state']='RELEASED'
  except BaseException as error:row['state']='UNKNOWN_AFTER_RELEASE_ERROR';self.errors.record('release:'+row['name'],error)
 def all(self):
  for slot in self.slots:self.release(slot)

def run(spec,start,wall,primary_box=None):
 global LAST
 if BC.CURRENT is None:raise RuntimeError('FIXED_OWNER_ENTRANCE_REQUIRED')
 owner=Owner();resources=Releases(owner);out=Path(spec['output']);fault=spec.get('fault');streams={};old_handler=None;old_timer=None;handler_owned=False;timer_owned=False
 result={'schema':'SUPERVISED_OPERATION/1','invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'registration_sha256':spec['registration_sha256'],'resource_rows':resources.rows,'accepted':False,'command':None,'intent_created':False,'application_cleanup':'NOT_ATTESTED'}
 repeated=OSError('REGISTERED_REPEATED_OBJECT')
 def file_close(f,name):
  if fault=='blocked_close' and name=='stdout':block()
  if fault=='close_before' and name=='stdout':raise OSError('REGISTERED_CLOSE_BEFORE')
  f.close()
  if fault=='close_after' and name=='stdout':raise OSError('REGISTERED_CLOSE_AFTER')
  if fault=='repeated_same_object':raise repeated
 def alarm(sig,frame):raise TimeoutError('COOPERATIVE_ONLY')
 try:
  if spec['mode']=='following' or (len(spec['argv'])>2 and spec['argv'][2]==str(Path(__file__).parent.parent/'following_work.py')):
   import runpy
   gate=runpy.run_path(str(Path(__file__).parent.parent/'gate_dependency.py'))
   gate['prepare_following'](spec)
  out.mkdir(mode=0o700)
  file_io(out/'attempt.json','x',lambda f:json.dump({'invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'state':'UNRESOLVED','end':spec['effective_end']},f))
  result['intent_created']=True
  if fault=='blocked_prepare':block()
  for r in spec['pins']:pin(r)
  if spec['argv']!=spec['expected_argv']:raise ValueError('PROTECTED_ARGV_MISMATCH')
  old_handler=signal.getsignal(signal.SIGALRM);old_timer=signal.getitimer(signal.ITIMER_REAL)
  handler_owned=True;signal.signal(signal.SIGALRM,alarm)
  timer_owned=True;signal.setitimer(signal.ITIMER_REAL,max(.001,spec['effective_work']-time.monotonic()))
  if fault=='hostile_args':
   class Hostile:
    def __str__(self):raise AssertionError('FORMAT_CALLED')
    def __repr__(self):raise AssertionError('REPR_CALLED')
   raise ValueError(Hostile())
  for name in ['stdout','stderr']:
   if fault=='partial_stderr' and name=='stderr':raise OSError('REGISTERED_STDERR_ACQUISITION')
   f=(out/name).open('xb',buffering=0);streams[name]=resources.own(name,f,lambda v,n=name:file_close(v,n))
  if fault=='partial_pipe':raise OSError('REGISTERED_PIPE_ACQUISITION')
  pair=os.pipe()
  for i,fd in enumerate(pair):resources.own('ready_'+str(i),fd,os.close)
  if fault=='partial_selector':raise OSError('REGISTERED_SELECTOR_ACQUISITION')
  selector=resources.own('selector',selectors.DefaultSelector(),lambda v:v.close())
  if fault=='partial_kqueue':raise OSError('REGISTERED_KQUEUE_ACQUISITION')
  queue=resources.own('kqueue',select.kqueue(),lambda v:v.close())
  # Retain the original local permission resource, now a readiness check. Child
  # ownership and actual exec permission are exclusively the fixed owner's.
  os.write(pair[1],b'G')
  if os.read(pair[0],1)!=b'G':raise ValueError('READY_TOKEN')
  if fault in ['repeated_same_object','blocked_failure']:raise repeated
  leaf=BC.CURRENT.command(spec);result['command']=leaf
  for name in ['stdout','stderr']:
   data=base64.b64decode(leaf['streams'][name],validate=True);written=streams[name].write(data)
   if fault=='short_write' and name=='stdout':written-=1
   if written!=len(data):raise OSError('OUTPUT_SHORT_WRITE')
  if leaf['exit']!=0:raise RuntimeError('COMMAND_NONZERO')
  if leaf['refusal'] is not None:raise RuntimeError('COMMAND_REFUSED')
 except BaseException as error:owner.capture('operation',error)
 finally:
  resources.all()
  if timer_owned:
   timer_owned=False
   try:
    signal.setitimer(signal.ITIMER_REAL,0)
    if fault=='timer_fault':raise OSError('REGISTERED_TIMER_AFTER_EFFECT')
   except BaseException as error:owner.record('timer_disarm',error)
  if handler_owned:
   handler_owned=False
   try:
    signal.signal(signal.SIGALRM,old_handler)
    if fault=='handler_fault':raise OSError('REGISTERED_HANDLER_AFTER_EFFECT')
   except BaseException as error:owner.record('handler_restore',error)
  if old_timer and old_timer[0]>0:
   # Restore remaining original timer; never renew its elapsed interval.
   try:signal.setitimer(signal.ITIMER_REAL,max(.000001,old_timer[0]-(time.monotonic()-start)),old_timer[1])
   except BaseException as error:owner.record('timer_restore',error)
 result['errors']=owner.wire();result['accepted']=owner.primary is None
 result['occurrences']=[{'step':step,'object_id':id(error)} for step,error in ([owner.primary] if owner.primary else [])+owner.secondary]
 LAST={'owner':owner,'result':result,'resources':resources}
 if primary_box is not None:primary_box.append(owner.primary[1] if owner.primary else None)
 return result

def compile_command(argv,spec):
 if spec['purpose'] not in ['inert_control','metadata']:raise RuntimeError('ACTUAL_COMPILER_GRAPH_NOT_SELECTED')
 if argv!=spec['expected_argv']:raise ValueError('PROTECTED_COMPILE_ARGV_MISMATCH')
 result=run(spec,time.monotonic(),time.time())
 if not result['accepted']:LAST['owner'].raise_original()
 return result

def publish(spec,result):
 """Required file publication, bounded readback and explicit assessment.

All operations run in the already owned operation process. An existing intent is
never accepted on reentry. Only the owner's collected return can admit this data.
"""
 out=Path(spec['output']);owner=LAST['owner'];fault=spec.get('fault');publication_rows=[]
 def write(name,value):
  def action(f):json.dump(value,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
  file_io(out/name,'x',action,publication_rows)
 def read(name):
  b=file_io(out/name,'rb',lambda f:f.read(800001),publication_rows)
  if len(b)>800000:raise ValueError('READBACK_BOUND')
  return b,json.loads(b)
 try:
  if fault=='blocked_failure' and owner.primary:block()
  if fault=='blocked_publish':block()
  if fault=='output_tamper':file_io(out/'stdout','ab',lambda f:f.write(b'X'),publication_rows)
  if result['command'] is not None:
   for name in ['stdout','stderr']:
    actual_output=file_io(out/name,'rb',lambda f:f.read(spec['stream_cap']+1),publication_rows)
    if actual_output!=base64.b64decode(result['command']['streams'][name],validate=True):raise ValueError('OUTPUT_READBACK_MISMATCH')
  if fault=='publication_before':raise OSError('REGISTERED_PUBLICATION_BEFORE')
  result['errors']=owner.wire();result['accepted']=owner.primary is None
  write('terminal.json',result)
  if fault=='publication_after':raise OSError('REGISTERED_PUBLICATION_AFTER')
  if fault=='blocked_readback':block()
  b,actual=read('terminal.json')
  if fault=='readback_malformed':actual={'invocation':'WRONG'}
  if actual!=result:raise ValueError('TERMINAL_READBACK_MISMATCH')
  if fault=='blocked_assessment':block()
  checks={'terminal_readback':actual==result,'current_invocation':actual['invocation']==spec['invocation'],'current_input':actual['input_sha256']==spec['input_sha256'],'resource_attempts':all(r['attempts']==1 for r in result['resource_rows']),'command_physical':result['command'] is None or result['command']['physical_collection']}
  assessment={'schema':'SUPERVISION_ASSESSMENT/1','invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'terminal_sha256':hashlib.sha256(b).hexdigest(),'checks':checks,'PASS':all(checks.values()) and result['accepted']}
  if fault=='assessment_stale':assessment['invocation']='STALE'
  if fault!='assessment_missing':write('assessment.json',assessment)
  ab,actual_assessment=read('assessment.json')
  if actual_assessment!=assessment or actual_assessment['invocation']!=spec['invocation'] or actual_assessment['input_sha256']!=spec['input_sha256']:raise ValueError('ASSESSMENT_BINDING')
  result={'kind':'complete','invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'terminal_sha256':hashlib.sha256(b).hexdigest(),'assessment_sha256':hashlib.sha256(ab).hexdigest(),'assessment':actual_assessment,'operation':result,'accepted':actual_assessment['PASS'] is True,'errors':owner.wire()}
  if fault=='blocked_return':block()
  result['publication_resources']=publication_rows
  return result
 except BaseException as error:
  owner.capture('required_publication_readback',error)
  return {'kind':'complete','invocation':spec['invocation'],'input_sha256':spec['input_sha256'],'accepted':False,'state':'UNKNOWN_REQUIRED_EVIDENCE','errors':owner.wire(),'operation':result,'publication_resources':publication_rows}
