"""Fixed two-sibling owner. No file I/O after bootstrap, no nested supervisor.

The operation sibling performs every required file/readback/assessment operation.
The command sibling has a gated exec. Only this owner creates/signals/waits either
PID. Its nonblocking event loop independently ends both at the original work end
and reserves original outer time for collection. Final host delivery is separate.
"""
import base64,ctypes,fcntl,hashlib,json,math,os,select,selectors,signal,socket,subprocess,sys,time
from pathlib import Path
import runpy
BOUND = runpy.run_path(str(Path(__file__).with_name('bound_imports.py')))
OBS = BOUND['module']('process_observation')
Owner = BOUND['module']('safe_errors').Owner
CONFINEMENT = BOUND['module']('confinement')

def finite(x):
 if type(x) not in (float,int) or not math.isfinite(x):raise ValueError('INVALID_END')
 return float(x)
def compose(s,start,wall):
 ambient=os.environ.get('AIEB_PARENT_DEADLINE');a=[]
 if ambient is not None:
  if not ambient.strip():raise ValueError('INVALID_AMBIENT')
  a.append(finite(float(ambient)))
 if s['ends'].get('end') is not None:a.append(finite(s['ends']['end']))
 t={k:start+(finite(s['ends'][k])/1000-wall) for k in ['work_wall_ms','outer_wall_ms','batch_wall_ms']}
 outer=min(start+5,t['outer_wall_ms'],t['batch_wall_ms'],*a);work=min(start+3,t['work_wall_ms'],outer-1)
 if not start<work<outer:raise ValueError('EXPIRED_END')
 return work,outer,{'ambient':ambient,'explicit':s['ends'].get('end'),'translated':t}
def image(pid):
 b=ctypes.create_string_buffer(4096);return os.fsdecode(b.value) if OBS.lib.proc_pidpath(pid,b,len(b))>0 else None

def run(s,start,wall,input_sha):
 work,outer,end_sources=compose(s,start,wall)
 confinement=CONFINEMENT.validate(s)
 protected=s['daemon_pid'];protected_identity=OBS.identity(protected)
 if type(protected) is not int or protected<=1 or protected_identity is None or not OBS.same(s.get('protected_identity',{}),protected_identity) or protected_identity['ppid']!=s['protected_identity']['ppid'] or protected_identity['pgid']!=s['protected_identity']['pgid']:raise ValueError('PROTECTED_PROCESS_BINDING')
 if s['purpose'] not in ['inert_control','metadata']:raise ValueError('COMPILER_NOT_ADMITTED')
 if s['argv']!=s['expected_argv']:raise ValueError('PROTECTED_ARGV')
 if s['graph']!={'operation':1,'command':1,'descendants':0}:raise ValueError('FIXED_GRAPH')
 if s['max_exec_events'] not in [1,2,3]:raise ValueError('EXEC_BOUND')
 if len(s['pins'])>20 or len(s['argv'])>32 or s['stream_cap']>262144:raise ValueError('INPUT_RESOURCE_BOUND')
 s={**s,'effective_work':work,'effective_end':outer,'input_sha256':input_sha}
 errors=Owner();nodes={};sel=None;kq=None;parent_sock=child_sock=None;gate_r=gate_w=None;pending=b'';received=b'';response=None;command_sent=False;deadline_stop=False;release_rows=[]
 record={'schema':'FIXED_SUPERVISION_RETURN/2','invocation':s['invocation'],'input_sha256':input_sha,'registration_sha256':s['registration_sha256'],'start':start,'wall':wall,'work_end':work,'outer_end':outer,'end_sources':end_sources,'nodes':nodes,'signals':[],'accepted':False,'application_cleanup':'NOT_ATTESTED','later_host_sink_self_release':'UNKNOWN','parentack':'NOT_PROVIDED'}
 def release(name,obj,fn):
  if obj is None:return
  row={'name':name,'attempts':1,'state':'RELEASE_ATTEMPTED'};release_rows.append(row)
  try:
   fn(obj)
   if s['mode']=='owner_close_after' and name=='operation:stdout':raise OSError('REGISTERED_OWNER_CLOSE_AFTER')
   if s['purpose']=='inert_control' and s.get('fault')=='stdin_close_after' and name=='command_stdin_parent':raise OSError('REGISTERED_STDIN_CLOSE_AFTER')
   row['state']='RELEASED'
  except BaseException as e:errors.record('release:'+name,e);row['state']='UNKNOWN_AFTER_RELEASE_ERROR'
 def launch(role,argv,pass_fds=()):
  if role=='command' and confinement is not None:env=CONFINEMENT.environment(s,outer)
  else:
   env=os.environ.copy();env.update(s.get('environment',{}));env['AIEB_PARENT_DEADLINE']=str(outer);env['PYTHONDONTWRITEBYTECODE']='1'
  stdin_fd=None
  try:
   if role=='command' and confinement is not None:
    stdin_fd=os.open('/dev/null',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    info=os.fstat(stdin_fd);flags=fcntl.fcntl(stdin_fd,fcntl.F_GETFL)
    record['command_stdin']={'dev':info.st_dev,'ino':info.st_ino,'flags':flags,'read_only':flags&os.O_ACCMODE==os.O_RDONLY,'parent_owned':True}
    if not record['command_stdin']['read_only']:raise RuntimeError('STDIN_NOT_READ_ONLY')
    if s['purpose']=='inert_control' and s.get('fault')=='stdin_after_open':raise OSError('REGISTERED_STDIN_AFTER_OPEN')
   p=subprocess.Popen(argv,stdin=stdin_fd if stdin_fd is not None else subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=s['cwd'],env=env,pass_fds=pass_fds,close_fds=True,start_new_session=True)
  finally:release('command_stdin_parent',stdin_fd,os.close)
  n={'pid':p.pid,'parent':os.getpid(),'process':p,'acquired':None,'argv':argv,'eof':[],'buffers':{'stdout':b'','stderr':b''},'signals':[],'images':[],'events':[],'term_at':None,'kill_sent':False,'refusal':None};nodes[role]=n
  n['acquired']=OBS.identity(p.pid)
  if n['acquired'] is None or n['acquired']['ppid']!=os.getpid() or n['acquired']['pgid']!=p.pid or p.pid==protected:raise RuntimeError('ACQUISITION_IDENTITY')
  kq.control([select.kevent(p.pid,filter=select.KQ_FILTER_PROC,flags=select.KQ_EV_ADD|select.KQ_EV_CLEAR,fflags=select.KQ_NOTE_EXEC|select.KQ_NOTE_FORK|select.KQ_NOTE_EXIT)],0,0)
  for name in ['stdout','stderr']:
   f=getattr(p,name);os.set_blocking(f.fileno(),False);sel.register(f,selectors.EVENT_READ,(role,name))
  return n
 def signal_node(role,n,sig):
  if n['process'].poll() is not None:return
  current=OBS.identity(n['pid'])
  if not OBS.same(n['acquired'],current) or current['ppid']!=os.getpid() or current['pgid']!=n['pid'] or n['pid']==protected or not OBS.same(protected_identity,OBS.identity(protected)) or os.getpgid(protected)==n['pid']:raise RuntimeError('UNOWNED_SIGNAL_REFUSED')
  row={'role':role,'signal':int(sig),'identity':current,'at':time.monotonic()};record['signals'].append(row);n['signals'].append(row);os.kill(n['pid'],sig)
 def refuse(role,n,label):
  if n['refusal'] is None:n['refusal']=label;errors.record(role+':'+label,RuntimeError(label))
 def collect_leaf(n):
  absent=False
  try:os.killpg(n['pid'],0)
  except ProcessLookupError:absent=True
  return {'pid':n['pid'],'acquired':n['acquired'],'exit':n['process'].returncode,'streams':{k:base64.b64encode(v).decode() for k,v in n['buffers'].items()},'eof':sorted(n['eof']),'group_absent':absent,'physical_collection':n['process'].returncode is not None and absent and len(n['eof'])==2,'refusal':n['refusal'],'images':n['images'],'signals':n['signals']}
 try:
  if s['mode']=='owner_selector':raise OSError('REGISTERED_OWNER_SELECTOR')
  sel=selectors.DefaultSelector()
  if s['mode']=='owner_kqueue':raise OSError('REGISTERED_OWNER_KQUEUE')
  kq=select.kqueue();parent_sock,child_sock=socket.socketpair();parent_sock.setblocking(False)
  if s['mode']=='owner_socket_after':raise OSError('REGISTERED_OWNER_SOCKET_AFTER')
  op=launch('operation',[sys.executable,'-B',str(Path(__file__).with_name('operation_entry.py')),str(child_sock.fileno())],(child_sock.fileno(),))
  release('child_socket_parent_copy',child_sock,lambda x:x.close());child_sock=None
  sel.register(parent_sock,selectors.EVENT_READ,('channel','read'));pending=json.dumps({'kind':'start','spec':s},separators=(',',':')).encode()+b'\n'
  while True:
   now=time.monotonic()
   if now>=work and not deadline_stop:
    deadline_stop=True;errors.record('original_work_end',TimeoutError('ORIGINAL_WORK_END'))
   for ev in kq.control([],6,0):
    role=next((r for r,n in nodes.items() if n['pid']==ev.ident),None)
    if role is None:raise RuntimeError('UNREGISTERED_PROCESS_EVENT')
    n=nodes[role];observed=image(n['pid']);current=OBS.identity(n['pid'])
    if len(n['events'])<5:n['events'].append({'flags':ev.fflags,'at':time.monotonic(),'identity':current,'image':observed})
    else:refuse(role,n,'EVENT_BOUND')
    if ev.fflags & select.KQ_NOTE_FORK:
     if role=='command' and s.get('fork_control') and confinement is not None:n['control_fork_observed']=True
     else:refuse(role,n,'FORK_UNKNOWN')
    if role=='command' and ev.fflags & select.KQ_NOTE_EXEC and observed:
     n['images'].append(observed)
     if observed not in s['allowed_images']:refuse(role,n,'UNREGISTERED_EXEC_IMAGE')
     if len(n['images'])>s['max_exec_events']:refuse(role,n,'EXEC_TRANSITION_BOUND')
   for role,n in nodes.items():
    leaf_timeout=role=='command' and s.get('leaf_seconds') is not None and now>=n['started']+s['leaf_seconds']
    if leaf_timeout:refuse(role,n,'COMMAND_WORK_END')
    if deadline_stop or n['refusal'] is not None:
     if n['term_at'] is None:signal_node(role,n,signal.SIGTERM);n['term_at']=now
     if not n['kill_sent'] and now>=n['term_at']+.1:signal_node(role,n,signal.SIGKILL);n['kill_sent']=True
   if now>=outer:
    for role,n in nodes.items():signal_node(role,n,signal.SIGKILL)
    errors.record('outer_end',TimeoutError('ORIGINAL_OUTER_END'));break
   if pending:
    try:
     count=parent_sock.send(pending);pending=pending[count:]
    except BlockingIOError:pass
    except BrokenPipeError:
     pending=b''
     if not deadline_stop:errors.record('owner_channel',EOFError('OPERATION_CLOSED_CHANNEL'))
   for key,_ in sel.select(min(.005,max(0,outer-now))):
    role,name=key.data
    if role=='channel':
     data=parent_sock.recv(65536)
     if not data:sel.unregister(parent_sock);continue
     received+=data
     if len(received)>800000:raise ValueError('CHANNEL_BYTE_BOUND')
     while b'\n' in received:
      line,received=received.split(b'\n',1);msg=json.loads(line)
      if msg.get('invocation')!=s['invocation']:raise ValueError('CHANNEL_INVOCATION')
      if msg['kind']=='command':
       if 'command' in nodes or deadline_stop or msg['argv']!=s['argv']:raise ValueError('ONCE_ONLY_COMMAND')
       gate_r,gate_w=os.pipe();argv=[sys.executable,'-B',str(Path(__file__).with_name('exec_handoff.py')),str(gate_r),json.dumps(s['argv'],separators=(',',':'))]
       leaf=launch('command',argv,(gate_r,));leaf['started']=time.monotonic();release('gate_read_parent',gate_r,os.close);gate_r=None
       os.write(gate_w,b'G');release('gate_write_parent',gate_w,os.close);gate_w=None
      elif msg['kind']=='complete':
       if response is not None or msg['input_sha256']!=input_sha:raise ValueError('COMPLETE_BINDING')
       response=msg
      else:raise ValueError('CHANNEL_OPERATION')
    else:
     n=nodes[role];data=os.read(key.fd,65536)
     if not data:sel.unregister(key.fileobj);n['eof'].append(name);continue
     if len(n['buffers'][name])+len(data)>s['stream_cap']:refuse(role,n,'OUTPUT_BOUND')
     n['buffers'][name]=(n['buffers'][name]+data)[:s['stream_cap']]
   for n in nodes.values():n['process'].poll()
   leaf=nodes.get('command')
   if leaf and not command_sent and leaf['process'].returncode is not None and len(leaf['eof'])==2:
    command_sent=True;pending+=json.dumps({'kind':'command_result','result':collect_leaf(leaf)},separators=(',',':')).encode()+b'\n'
   if all(n['process'].returncode is not None and len(n['eof'])==2 for n in nodes.values()) and nodes:break
 except BaseException as e:errors.record('owner_operation',e)
 finally:
  # Independent owner never invokes operation-side callbacks during collection.
  for role,n in nodes.items():
   try:
    if n['process'].poll() is None:signal_node(role,n,signal.SIGKILL)
   except BaseException as e:errors.record('signal:'+role,e)
   try:n['process'].wait(timeout=max(.001,outer-time.monotonic()))
   except BaseException as e:errors.record('wait:'+role,e)
  try:
   if s['mode']=='owner_drain':raise OSError('REGISTERED_OWNER_DRAIN')
   if sel is not None:
    while time.monotonic()<outer and any(len(n['eof'])<2 for n in nodes.values()):
     for key,_ in sel.select(.005):
      role,name=key.data
      if role=='channel':
       try:
        data=parent_sock.recv(65536)
        if not data:sel.unregister(parent_sock)
       except BaseException as e:
        errors.record('drain_channel',e);sel.unregister(parent_sock)
       continue
      n=nodes[role]
      try:data=os.read(key.fd,65536)
      except BaseException as e:errors.record('drain:'+role,e);sel.unregister(key.fileobj);continue
      if not data:sel.unregister(key.fileobj);n['eof'].append(name)
      else:n['buffers'][name]=(n['buffers'][name]+data)[:s['stream_cap']]
  except BaseException as e:errors.record('final_drain',e)
  for role,n in nodes.items():
   for name in ['stdout','stderr']:release(role+':'+name,getattr(n['process'],name),lambda f:f.close())
   try:n.update(collect_leaf(n))
   except BaseException as e:
    errors.record('collection_readback:'+role,e);n.update(exit=n['process'].returncode,physical_collection=False,group_absent=None,collection_state='UNKNOWN')
   n.pop('process');n['streams_sha256']={k:hashlib.sha256(v).hexdigest() for k,v in n.pop('buffers').items()}
  release('gate_read_partial',gate_r,os.close);release('gate_write_partial',gate_w,os.close)
  release('parent_socket',parent_sock,lambda x:x.close());release('child_socket',child_sock,lambda x:x.close());release('selector',sel,lambda x:x.close());release('kqueue',kq,lambda x:x.close())
 record['confinement']={'policy_sha256':confinement['policy_sha256'],'expected_image_sequence':[sys.executable,CONFINEMENT.WRAPPER,confinement['inner_argv'][0]],'observed_exec_events_complete':False,'ordering_basis':'gated code plus literal wrapper argv; kqueue may coalesce','command_environment_keys':list(CONFINEMENT.ENV_KEYS)} if confinement else None
 record.update(response=response,errors=errors.wire(),releases=release_rows,finished=time.monotonic(),physical_collection=all(n['physical_collection'] for n in nodes.values()),deadline_stop=deadline_stop)
 record['within_original_end']=record['finished']<outer
 record['accepted']=bool(response and response.get('accepted') is True and nodes['operation']['exit']==0 and errors.primary is None and record['physical_collection'] and record['within_original_end'])
 # Exact argv remains in the caller's immutable submitted command. Return a
 # current hash/length binding, avoiding recursively escaped bulk in receipts.
 for role,n in nodes.items():
  if role!='command':continue
  argv=n.pop('argv');n['argv_prefix']=argv[:4];wire=json.dumps(argv,separators=(',',':')).encode()
  n['argv_binding']={'size':len(wire),'sha256':hashlib.sha256(wire).hexdigest()}
  if role=='command':
   protected=argv[4].encode();n['argv_binding'].update(protected_size=len(protected),protected_sha256=hashlib.sha256(protected).hexdigest())
 return record
if __name__=='__main__':
 start=time.monotonic();wall=time.time();argument=sys.argv[1]
 if len(argument.encode())>131072:raise ValueError('INPUT_CAP')
 spec=json.loads(argument);result=run(spec,start,wall,hashlib.sha256(argument.encode()).hexdigest())
 BOUND['module']('host_collection').notify(result)
 print(json.dumps(result,separators=(',',':')))
 sys.exit(0 if result['physical_collection'] and result['within_original_end'] else 1)
