"""Fixed two-sibling owner. No file I/O after bootstrap, no nested supervisor.

The operation sibling performs every required file/readback/assessment operation.
The command sibling has a gated exec. Only this owner creates/signals/waits either
PID. Its nonblocking event loop independently ends both at the original work end
and reserves original outer time for collection. The operation owns public stdout through flush/close; process exit completes it.
"""
import fcntl
import stage_confinement as CONF
import base64,ctypes,hashlib,json,math,os,select,selectors,signal,socket,subprocess,sys,time
from pathlib import Path
import stage_process as OBS
from stage_errors import Owner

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
 profile=s.get('execution_profile','source')
 if profile not in ['source','native15']:raise ValueError('EXECUTION_PROFILE')
 work_cap,outer_cap=(15,35) if profile=='native15' else (3,5)
 outer=min(start+outer_cap,t['outer_wall_ms'],t['batch_wall_ms'],*a);work=min(start+work_cap,t['work_wall_ms'],outer-1)
 if not start<work<outer:raise ValueError('EXPIRED_END')
 return work,outer,{'ambient':ambient,'explicit':s['ends'].get('end'),'translated':t}
def image(pid):
 b=ctypes.create_string_buffer(4096);return os.fsdecode(b.value) if OBS.lib.proc_pidpath(pid,b,len(b))>0 else None

def operation_path():return Path(__file__).with_name('stage_operation.py')

def run(s,start,wall,input_sha):
 work,outer,end_sources=compose(s,start,wall)
 protected=s['protected_pid']
 if type(protected) is not int or protected<=1:raise ValueError('PROTECTED_PROCESS_REQUIRED')
 protected_identity=OBS.identity(protected)
 if protected_identity is None:raise ValueError('PROTECTED_PROCESS_ABSENT')
 if s['purpose']!='public_native_stage' or s['mode']!='stage' or s.get('fault') is not None:raise ValueError('PUBLIC_STAGE_ONLY')
 if s['argv']!=s['expected_argv']:raise ValueError('PROTECTED_ARGV')
 route=s.get('compiler_route','single')
 if route not in ['single','staged','discovery','object','integrated']:raise ValueError('COMPILER_ROUTE')
 graph={'operation':1,'command':1,'descendants':0}
 from stage_jobs import ROLES,SINGLE_ROLES,SINGLE_SCHEMA
 selected_schema=s.get('integrated_input_schema')
 if 'integrated_input_schema' in s and (route!='integrated' or selected_schema!=SINGLE_SCHEMA):raise ValueError('INTEGRATED_GRAPH_SELECTION')
 expected_roles={'discovery':['dependency_scan'],'object':['native_object']}.get(route,list(SINGLE_ROLES if selected_schema==SINGLE_SCHEMA else ROLES))
 expected_jobs=len(expected_roles)
 if route in ('staged','discovery','object','integrated'):graph['commands_cumulative']=expected_jobs
 if (route=='integrated')!=(s.get('stage_purpose')=='integrated-staging-observation'):raise ValueError('PURPOSE_ROUTE_BINDING')
 if (route=='discovery')!=(s.get('stage_purpose')=='dependency-discovery') or (route=='object')!=(s.get('stage_purpose')=='object-compilation-observation'):raise ValueError('PURPOSE_ROUTE_BINDING')
 if s['graph']!=graph or (s.get('execution_profile','source')=='native15' and route not in ('staged','discovery','object','integrated')):raise ValueError('FIXED_GRAPH')
 if s['max_exec_events'] not in [1,2,3]:raise ValueError('EXEC_BOUND')
 if len(s['pins'])>20 or len(s['argv'])>32 or s['stream_cap']>262144:raise ValueError('INPUT_RESOURCE_BOUND')
 s={**s,'effective_work':work,'effective_end':outer,'input_sha256':input_sha}
 errors=Owner();nodes={};sel=None;kq=None;parent_sock=child_sock=None;gate_r=gate_w=None;pending=b'';received=b'';response=None;command_sent=False;job_plan=None;active_command=None;completed_jobs=[];active_boundary=None;deadline_stop=False;release_rows=[]
 record={'schema':'FIXED_SUPERVISION_RETURN/1','invocation':s['invocation'],'input_sha256':input_sha,'registration_sha256':s['registration_sha256'],'start':start,'wall':wall,'work_end':work,'outer_end':outer,'end_sources':end_sources,'nodes':nodes,'signals':[],'accepted':False,'application_cleanup':'NOT_ATTESTED','later_host_sink_self_release':'UNKNOWN','parentack':'NOT_PROVIDED'}
 def release(name,obj,fn):
  if obj is None:return
  row={'name':name,'attempts':1,'state':'RELEASE_ATTEMPTED'};release_rows.append(row)
  try:
   fn(obj)
   row['state']='RELEASED'
  except BaseException as e:errors.record('release:'+name,e);row['state']='UNKNOWN_AFTER_RELEASE_ERROR'
 def launch(role,argv,pass_fds=()):
  if role.startswith('command'):
   env=CONF.environment(active_boundary,outer)
  else:
   env=os.environ.copy();env.update(s.get('environment',{}));env['AIEB_PARENT_DEADLINE']=str(outer);env['PYTHONDONTWRITEBYTECODE']='1'
  stdin_fd=None
  try:
   if role.startswith('command'):
    stdin_fd=os.open('/dev/null',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    if fcntl.fcntl(stdin_fd,fcntl.F_GETFL)&os.O_ACCMODE!=os.O_RDONLY:raise ValueError('READ_ONLY_STDIN_REQUIRED')
   p=subprocess.Popen(argv,stdin=stdin_fd if stdin_fd is not None else subprocess.DEVNULL,stdout=None if role=='operation' else subprocess.PIPE,stderr=subprocess.PIPE,cwd=active_boundary['common']['cwd'] if role.startswith('command') else s['cwd'],env=env,pass_fds=pass_fds,close_fds=True,start_new_session=True,**({'umask':0o077} if role.startswith('command') and active_boundary['schema'] in ('PUBLIC_LITERAL_OBJECT_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2') else {}))
  finally:release(role+':stdin_parent',stdin_fd,os.close)
  n={'pid':p.pid,'parent':os.getpid(),'process':p,'acquired':None,'argv':argv,'eof':[],'forwarded':['stdout'] if role=='operation' else [],'buffers':{'stdout':b'','stderr':b''},'signals':[],'images':[],'events':[],'term_at':None,'kill_sent':False,'refusal':None,'streams_closed':False,'allowed_images':s['allowed_images'],'max_exec_events':s['max_exec_events']};nodes[role]=n
  n['acquired']=OBS.identity(p.pid)
  if n['acquired'] is None or n['acquired']['ppid']!=os.getpid() or n['acquired']['pgid']!=p.pid or p.pid==protected:raise RuntimeError('ACQUISITION_IDENTITY')
  kq.control([select.kevent(p.pid,filter=select.KQ_FILTER_PROC,flags=select.KQ_EV_ADD|select.KQ_EV_CLEAR,fflags=select.KQ_NOTE_EXEC|select.KQ_NOTE_FORK|select.KQ_NOTE_EXIT)],0,0)
  for name in ['stdout','stderr']:
   f=getattr(p,name)
   if f is not None:os.set_blocking(f.fileno(),False);sel.register(f,selectors.EVENT_READ,(role,name))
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
  return {'pid':n['pid'],'acquired':n['acquired'],'exit':n['process'].returncode,'streams':{k:base64.b64encode(v).decode() for k,v in n['buffers'].items()},'eof':sorted(n['eof']),'group_absent':absent,'physical_collection':n['process'].returncode is not None and absent and len(n['eof'])+len(n['forwarded'])==2,'refusal':n['refusal'],'images':n['images'],'signals':n['signals']}
 try:
  sel=selectors.DefaultSelector()
  kq=select.kqueue();parent_sock,child_sock=socket.socketpair();parent_sock.setblocking(False)
  op=launch('operation',[sys.executable,'-B',str(operation_path()),str(child_sock.fileno())],(child_sock.fileno(),))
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
    if ev.fflags & select.KQ_NOTE_FORK:refuse(role,n,'FORK_UNKNOWN')
    if role.startswith('command') and ev.fflags & select.KQ_NOTE_EXEC and observed:
     n['images'].append(observed)
     if observed not in n['allowed_images']:refuse(role,n,'UNREGISTERED_EXEC_IMAGE')
     if len(n['images'])>n['max_exec_events']:refuse(role,n,'EXEC_TRANSITION_BOUND')
   for role,n in nodes.items():
    leaf_timeout=role.startswith('command') and s.get('leaf_seconds') is not None and now>=n['started']+s['leaf_seconds']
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
       if deadline_stop or errors.primary is not None:raise ValueError('COMMAND_AFTER_FAILURE')
       admission=msg['admission'];staged='jobs' in admission
       if staged:
        if route not in ('staged','discovery','object','integrated'):raise ValueError('STAGED_ROUTE_NOT_SELECTED')
        index=msg.get('job_index')
        if type(index) is not int or index!=len(completed_jobs) or index>=expected_jobs:raise ValueError('STAGED_COMMAND_ORDER')
        if admission.get('plan_sha256')!=s['registration_sha256'] or admission.get('profile')!=s.get('execution_profile','source'):raise ValueError('STAGED_PLAN_BINDING')
        if route=='integrated' and admission.get('input_schema')!=selected_schema:raise ValueError('INTEGRATED_GRAPH_SELECTION')
        if job_plan is None:
         if index!=0 or len(admission['jobs'])!=expected_jobs or [j['role'] for j in admission['jobs']]!=expected_roles:raise ValueError('STAGED_PLAN_COUNT')
         job_plan=admission
        if admission!=job_plan or active_command is not None:raise ValueError('STAGED_PLAN_CHANGED_OR_ACTIVE')
        job=job_plan['jobs'][index]
        if msg['argv']!=job['argv'] or len(msg['argv'])>64:raise ValueError('STAGED_COMMAND_ARGV')
        graph=job['graph'];images=[r['path'] for r in job['images']];events=job['max_exec_events'];role='command_'+str(index)
       else:
        if route!='single' or job_plan is not None or 'command' in nodes or msg['argv']!=s['argv'] or s.get('execution_profile','source')!='source':raise ValueError('ONCE_ONLY_COMMAND')
        graph=admission['graph'];images=admission['images'];events=admission['max_exec_events'];role='command'
       if graph!={'processes':1,'descendants':0} or not images or len(images)>3 or events not in [1,2,3]:raise ValueError('COMPILER_GRAPH_REFUSED')
       CONF.verify_owned(admission['owned_entry'])
       if admission['owned_entry']['entry']!=str(Path(s['stage']['output'])/'entry'):raise ValueError('OWNED_ENTRY_BINDING')
       active_boundary=CONF.validate(job)
       if active_boundary['schema'] in ('PUBLIC_LITERAL_DISCOVERY_BOUNDARY/2','PUBLIC_LITERAL_OBJECT_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'):
        from stage_discovery_cache import verify_binding
        verify_binding(admission['scratch_binding'])
        if admission['scratch_binding']['owned_entry']!=admission['owned_entry']:raise ValueError('SCRATCH_OWNER_BINDING')
       images=active_boundary['images'];events=active_boundary['max_exec_events']
       limited=active_boundary['schema']=='PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'
       if selected_schema==SINGLE_SCHEMA and (limited!=(job['role']=='link') or active_boundary['common']['scratch']['schema']!='COMPILER_SCRATCH/3'):raise ValueError('SINGLE_SOURCE_JOB_BOUNDARY')
       if limited:
        import stage_link_limit as L
        if route!='integrated' or index!=expected_roles.index('link') or job['role']!='link' or active_boundary['process_limit']['invocation']!=s['invocation'] or active_boundary['process_limit']['declaration']['request_ends']!=s['ends']:raise ValueError('LINK_LIMIT_OWNER_SUBJECT')
        parent_limit=L.read_limits()
       gate_r,gate_w=os.pipe();argv=[sys.executable,'-B',str(Path(__file__).with_name('stage_exec.py')),str(gate_r),json.dumps(active_boundary,separators=(',',':'))]
       leaf=launch(role,argv,(gate_r,));leaf['started']=time.monotonic();leaf['allowed_images']=[sys.executable,*images];leaf['max_exec_events']=events;active_command=role;command_sent=False
       release('gate_read_parent'+(':'+role if staged else ''),gate_r,os.close);gate_r=None
       if errors.primary is not None:raise RuntimeError('ACQUISITION_RELEASE_UNKNOWN')
       if active_boundary['schema'] in ('PUBLIC_LITERAL_DISCOVERY_BOUNDARY/2','PUBLIC_LITERAL_OBJECT_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'):verify_binding(admission['scratch_binding'])
       if limited:
        image_releases=[];leaf['limit_image_releases']=image_releases
        L.check_images(active_boundary['process_limit'],image_releases)
        if any(r['state']!='RELEASED' or r['attempts']!=1 for r in image_releases):raise ValueError('LINK_LIMIT_RELEASE')
        leaf['parent_process_limit']={'pid':os.getpid(),'before':parent_limit}
        if time.monotonic()>=work:raise ValueError('ORIGINAL_WORK_END')
       os.write(gate_w,b'G');release('gate_write_parent'+(':'+role if staged else ''),gate_w,os.close);gate_w=None
      elif msg['kind']=='prepared':
       if 'prepared' in record or msg['input_sha256']!=input_sha:raise ValueError('PREPARED_BINDING')
       record['prepared']=msg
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
   leaf=nodes.get(active_command)
   if leaf and not command_sent and leaf['process'].returncode is not None and len(leaf['eof'])==2:
    command_sent=True
    result=collect_leaf(leaf)
    if job_plan is not None:
     # Nonzero execution is known before releases; preserve that chronology.
     if type(result['exit']) is int and result['exit']!=0 and not deadline_stop and result['refusal'] is None:errors.record('compiler_exit',RuntimeError('COMPILER_EXIT_NONZERO'))
     if active_boundary['schema'] in ('PUBLIC_LITERAL_OBJECT_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/1','PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2'):
      try:verify_binding(job_plan['scratch_binding'])
      except BaseException as error:errors.capture('object_cache_after_wait',error)
     for name in ['stdout','stderr']:release(active_command+':'+name,getattr(leaf['process'],name),lambda f:f.close())
     leaf['streams_closed']=True;leaf['collected_at']=time.monotonic()
     result.update(confinement=active_boundary,schema='STAGED_JOB_RETURN/2',deadline_stop=deadline_stop,invocation=s['invocation'],registration_sha256=s['registration_sha256'],protected_argv_sha256=hashlib.sha256(json.dumps(job_plan['jobs'][len(completed_jobs)]['argv'],separators=(',',':')).encode()).hexdigest(),handoff_argv=leaf['argv'],streams_closed=True,job_index=len(completed_jobs),accepted=result['physical_collection'] and result['exit']==0 and result['refusal'] is None and errors.primary is None)
     if active_boundary['schema']=='PUBLIC_LITERAL_INTEGRATED_BOUNDARY/2':
      parent_limit=leaf['parent_process_limit'];parent_limit['after']=L.read_limits()
      result.update(schema='STAGED_JOB_RETURN/3',parent_process_limit=dict(parent_limit))
     if result['accepted']:completed_jobs.append(active_command)
     elif errors.primary is None:errors.record('staged_job_failed',RuntimeError('COLLECTION_INCOMPLETE_OR_UNKNOWN' if not result['physical_collection'] else 'JOB_RECEIPT_INVALID_OR_UNKNOWN'))
    pending+=json.dumps({'kind':'command_result','result':result},separators=(',',':')).encode()+b'\n';active_command=None
   if all(n['process'].returncode is not None and len(n['eof'])+len(n['forwarded'])==2 for n in nodes.values()) and nodes:break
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
   if sel is not None:
    while time.monotonic()<outer and any(len(n['eof'])+len(n['forwarded'])<2 for n in nodes.values()):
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
   if not n['streams_closed']:
    for name in ['stdout','stderr']:release(role+':'+name,getattr(n['process'],name),lambda f:f.close())
    n['streams_closed']=True
   try:n.update(collect_leaf(n))
   except BaseException as e:
    errors.record('collection_readback:'+role,e);n.update(exit=n['process'].returncode,physical_collection=False,group_absent=None,collection_state='UNKNOWN')
   n.pop('process');n['streams_sha256']={k:hashlib.sha256(v).hexdigest() for k,v in n.pop('buffers').items()}
  release('gate_read_partial',gate_r,os.close);release('gate_write_partial',gate_w,os.close)
  release('parent_socket',parent_sock,lambda x:x.close());release('child_socket',child_sock,lambda x:x.close());release('selector',sel,lambda x:x.close());release('kqueue',kq,lambda x:x.close())
 record.update(completed_jobs=completed_jobs,job_plan=job_plan,response=response,errors=errors.wire(),releases=release_rows,finished=time.monotonic(),physical_collection=all(n['physical_collection'] for n in nodes.values()),deadline_stop=deadline_stop)
 record['within_original_end']=record['finished']<outer
 record['accepted']=bool(response and response.get('accepted') is True and nodes.get('operation',{}).get('exit')==0 and response.get('public_output',{}).get('complete') is True and errors.primary is None and (job_plan is None or len(completed_jobs)==expected_jobs) and record['physical_collection'] and record['within_original_end'])
 return record
