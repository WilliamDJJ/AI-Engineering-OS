"""Ordinary caller capture using the existing errors, releases and Darwin identity.

The one existing inner owner remains responsible for its two children. This
caller may signal that owner only after its bound collected-children notice.
There is no extra watchdog process. Original ends never change during cleanup.
Kernel-uninterruptible host I/O and an owner that cannot establish collection
remain UNKNOWN; they cannot yield a successful required terminal.
"""
import base64,ctypes,hashlib,json,math,os,selectors,signal,subprocess,time,uuid
from pathlib import Path
from accepted.safe_errors import Owner
from accepted.command_supervision import Releases
from accepted import process_observation as OBS
from accepted.owned_supervision import remaining

CAP=262144
def wire(v):return json.dumps(v,separators=(',',':'),allow_nan=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def finite_end(ends):
 now=time.monotonic();wall=time.time()*1000
 if any(type(ends[k]) not in (int,float) or not math.isfinite(ends[k]) for k in ('work','outer','batch')):raise ValueError('HOST_NONFINITE_END')
 values=[now+(float(ends[k])-wall)/1000 for k in ('outer','batch')]
 ambient=os.environ.get('AIEB_PARENT_DEADLINE')
 if ambient is not None:values.append(float(ambient))
 return min(values)
def pinned(ref,end=None):
 p=Path(ref['path'])
 if not p.is_absolute() or p.resolve()!=p:raise ValueError('HOST_PIN_CANONICAL')
 local=Owner();slots=Releases(local);fd=None;data=None
 try:
  fd=slots.own('pin:'+str(p),os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),os.close)
  import stat
  s=os.fstat(fd)
  if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size!=ref['size']:raise ValueError('HOST_PIN_OBJECT')
  h=hashlib.sha256();n=0
  while True:
   if end is not None and time.monotonic()>=end:raise TimeoutError('HOST_PIN_END')
   b=os.read(fd,min(65536,ref['size']+1-n))
   if not b:break
   h.update(b);n+=len(b)
   if n>ref['size']:raise ValueError('HOST_PIN_SIZE')
  a=os.fstat(fd);named=p.stat(follow_symlinks=False)
  if n!=ref['size'] or h.hexdigest()!=ref['sha256'] or any(getattr(s,k)!=getattr(a,k) or getattr(s,k)!=getattr(named,k) for k in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')):raise ValueError('HOST_PIN_BYTES')
  data={k:getattr(s,'st_'+k) for k in ('dev','ino','uid','mode','nlink','size')}
 except BaseException as e:local.capture('host_pin',e)
 finally:slots.all()
 local.raise_original()
 return data

def capture(argv,cwd,ends,protected,invocation,expected_input,pins,out,fault=None,expected_children=2,fixture_observer=None):
 """One real owner subprocess, bounded live streams and actual wait/EOF.

 Faults are disclosed synthetic host-boundary controls, never native options.
 All output stays in the exact create-only test root supplied by the caller.
 """
 if type(expected_children) is not int or expected_children not in (2,3,4):raise ValueError('HOST_CHILD_GRAPH')
 errors=Owner();releases=Releases(errors);start=time.monotonic();wall=time.time()*1000
 outer=finite_end(ends);work=min(start+3,start+(ends['work']-wall)/1000,outer-.25)
 if not start<work<outer:raise ValueError('HOST_EXPIRED_END')
 encoded=wire(argv).encode()
 if len(encoded)>131072:raise ValueError('HOST_INPUT_BOUND')
 if not OBS.same(protected,OBS.identity(protected['pid'])):raise ValueError('HOST_PROTECTED_IDENTITY')
 objects=[{'reference':r,'object':pinned(r,work)} for r in pins]
 if time.monotonic()>=work:raise TimeoutError('HOST_PIN_END')
 out=Path(out);out.mkdir(mode=0o700)
 token=str(uuid.uuid4());p=None;notice=None;collected=False;streams={'stdout':bytearray(),'stderr':bytearray()};seen={k:0 for k in streams};digests={k:hashlib.sha256() for k in streams};eof=set();nwire=bytearray();sigrows=[];term_at=None;kill_sent=False;late=False
 rec={'schema':'ORDINARY_HOST_CAPTURE/1','argv':argv,'argv_sha256':sha(encoded),'invocation':invocation,'expected_input_sha256':expected_input,'protected':protected,'pins':objects,'token':token,'ends':ends,'start':start,'work_end':work,'outer_end':outer,'fault':fault,'expected_cumulative_children':expected_children,'errors':None,'releases':releases.rows,'collection_notice':None}
 def emit(name,data):
  if len(data)>CAP:raise ValueError('HOST_PUBLICATION_BOUND')
  remaining(outer);fd=None;local=Owner();slots=Releases(local)
  try:
   fd=slots.own('publication:'+name,os.open(out/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_NONBLOCK,0o600),os.close)
   offset=0
   while offset<len(data):
    remaining(outer);n=os.write(fd,data[offset:offset+65536])
    if n<=0:raise OSError('HOST_PUBLICATION_SHORT_WRITE')
    offset+=n
  except BaseException as error:local.capture('host_publication',error)
  finally:slots.all()
  local.raise_original();remaining(outer)
 def signal_owner(sig):
  if not collected:raise RuntimeError('HOST_OWNER_CHILDREN_NOT_COLLECTED')
  if p.poll() is not None:return
  cur=OBS.identity(p.pid)
  if not OBS.same(rec['acquired'],cur) or cur['ppid']!=os.getpid() or cur['pgid']!=p.pid or p.pid==protected['pid'] or not OBS.same(protected,OBS.identity(protected['pid'])):raise RuntimeError('HOST_UNOWNED_SIGNAL')
  sigrows.append({'signal':int(sig),'identity':cur,'at':time.monotonic()});os.kill(p.pid,sig)
 try:
  nr,nw=os.pipe();releases.own('notice_read',nr,os.close);ws=releases.own('notice_write',nw,os.close)
  sel=releases.own('selector',selectors.DefaultSelector(),lambda x:x.close())
  env=os.environ.copy();env.update(AIEB_HOST_COLLECTION_FD=str(nw),AIEB_HOST_COLLECTION_TOKEN=token,AIEB_PARENT_DEADLINE=str(outer-.2),PYTHONDONTWRITEBYTECODE='1')
  emit('intent.json',wire({'argv':argv,'ends':ends,'token':token,'pins':objects,'invocation':invocation}).encode())
  p=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(nw,),close_fds=True,start_new_session=True)
  rec['pid']=p.pid;rec['parent']=os.getpid();rec['acquired']=OBS.identity(p.pid)
  image=ctypes.create_string_buffer(4096)
  rec['observed_image']=os.fsdecode(image.value) if OBS.lib.proc_pidpath(p.pid,image,len(image))>0 else None
  if not rec['acquired'] or rec['acquired']['ppid']!=os.getpid() or rec['acquired']['pgid']!=p.pid or p.pid==protected['pid']:raise RuntimeError('HOST_ACQUISITION_IDENTITY')
  releases.release(releases.slots[1])
  os.set_blocking(nr,False);sel.register(nr,selectors.EVENT_READ,'notice')
  for name in streams:
   f=getattr(p,name);releases.own(name,f,lambda x:x.close());os.set_blocking(f.fileno(),False);sel.register(f,selectors.EVENT_READ,name)
  while True:
   now=time.monotonic()
   # The inner work limit has already governed both children. Their original
   # outer reserve also covers publication/host collection; never start a new end.
   if now>=outer-.2 and term_at is None and p.poll() is None and collected:
    errors.record('host_report_end',TimeoutError('HOST_ORIGINAL_REPORT_END'));signal_owner(signal.SIGTERM);term_at=now
   if term_at is not None and not kill_sent and now>=term_at+.05:
    signal_owner(signal.SIGKILL);kill_sent=True
   if now>=outer and not late:
    late=True;errors.record('host_outer_end',TimeoutError('HOST_ORIGINAL_OUTER_END'))
   # Missing collection does not authorize killing the owner or orphaning its
   # children. Keep foreground responsibility; a late result is UNKNOWN/FAIL.
   # The inner forced owner keeps its original earlier end, never a renewed end.
   if fixture_observer is not None and now<work:
    observation=fixture_observer()
    if observation is not None:
     rec['fixture_observation']=observation
     fixture_observer=None
   for key,_ in sel.select(.005):
    name=key.data
    try:data=os.read(key.fd,65536 if name!='notice' else 4097)
    except BlockingIOError:continue
    if not data:
     sel.unregister(key.fileobj);eof.add(name);continue
    if name=='notice':
     if len(nwire)+len(data)>4096:raise ValueError('HOST_NOTICE_BOUND')
     nwire.extend(data)
     if nwire.endswith(b'\n') and notice is None:
      notice=json.loads(nwire);rec['collection_notice']=notice
      valid=notice.get('schema')=='HOST_COLLECTION/1' and notice.get('token')==token and notice.get('pid')==p.pid and OBS.same(rec['acquired'],notice.get('identity')) and notice.get('invocation')==invocation and (expected_input is None or notice.get('input_sha256')==expected_input)
      ns=notice.get('nodes')
      valid=valid and type(ns) is list and 1<=len(ns)<=expected_children and notice.get('physical_collection') is True
      valid=valid and all(n.get('physical_collection') is True and n.get('group_absent') is True and n.get('exit') is not None and n['parent']==p.pid and n['acquired']['ppid']==p.pid and n['pid']==n['acquired']['pid']==n['acquired']['pgid'] and n['pid']!=protected['pid'] and sorted(n.get('eof',[])+(n.get('forwarded') or []))==['stderr','stdout'] for n in ns)
      if not valid:errors.record('host_notice',ValueError('HOST_COLLECTION_BINDING'))
      else:collected=True
    else:
     seen[name]+=len(data);digests[name].update(data)
     room=max(0,CAP-len(streams[name]));streams[name].extend(data[:room])
     if seen[name]>CAP and not any(x[0]=='host_stream_bound' for x in ([errors.primary] if errors.primary else [])+errors.secondary):errors.record('host_stream_bound',ValueError('HOST_STREAM_BOUND'))
   if p.poll() is not None and {'stdout','stderr','notice'}<=eof:break
  if not collected:raise ValueError('HOST_MISSING_COLLECTION')
  if fault=='collection_unknown':
   rec['synthetic_collection_refusal']={'original_notice_preserved':True,'original_physical_collection':True}
   errors.record('host_collection_unknown',RuntimeError('INJECTED_COLLECTION_UNKNOWN'))
  if fault=='capture_close_after':
   slot=next(x for x in releases.slots if x[2]['name']=='stdout');original=slot[1]
   def close_after(v):original(v);raise OSError('HOST_CLOSE_AFTER_EFFECT')
   slot[1]=close_after
 except BaseException as e:errors.capture('host_capture',e)
 finally:
  # A captured error cannot drop an owner. Drain within the same original clock;
  # if collection is unknowable, retain foreground hold and never mark PASS.
  if p is not None and p.poll() is None:
   if collected:
    try:signal_owner(signal.SIGKILL)
    except BaseException as e:errors.record('host_final_signal',e)
   try:p.wait(timeout=max(.001,outer-time.monotonic()))
   except subprocess.TimeoutExpired:
    errors.record('host_collection_unknown',RuntimeError('OWNER_COLLECTION_UNKNOWN'))
    p.wait()  # explicit foreground UNKNOWN tail; no deadline renewal or success
  releases.all()
 rec.update(exit_code=p.returncode if p else None,eof=sorted(eof),physical_collection=p is not None and p.returncode is not None and {'stdout','stderr','notice'}<=eof,children_collected=collected,signals=sigrows,seen_bytes=seen,stream_sha256={k:v.hexdigest() for k,v in digests.items()},errors=errors.wire(),finished=time.monotonic(),within_original_end=time.monotonic()<outer)
 for name,b in streams.items():emit(name,bytes(b))
 rec['accepted']=errors.primary is None and rec['physical_collection'] and rec['children_collected'] and rec['within_original_end'] and all(x['state']=='RELEASED' and x['attempts']==1 for x in releases.rows)
 emit('terminal.json',wire(rec).encode())
 output=bytes(streams['stdout']).decode('utf8',errors='strict')
 returned={'exit_code':rec['exit_code'],'session_id':None,'chunk_id':'host:'+str(rec.get('pid'))+':'+token,'output':output,'host_terminal':str(out/'terminal.json'),'host_terminal_sha256':sha(wire(rec).encode())}
 remaining(outer)
 return returned,rec
