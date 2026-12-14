"""Private finite workflow. Only externally collected finalization admits a step.

The immutable selected binding is adjacent data, permitting exact-source review
in a separately registered owned root. It is not a reset/recovery input.
"""
import contextlib,fcntl,hashlib,json,os,runpy,stat,sys
from pathlib import Path
from . import error_transfer as ET
from .safe_errors import Owner
HERE=Path(__file__).resolve().parent
LIMIT=262144
class Halt(RuntimeError):pass
def encode(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def digest(b):return hashlib.sha256(b).hexdigest()
def raised(owner):
    if owner.primary is not None:
        error=owner.primary[1];ET.attach(error,owner);raise error
def call(owner,step,fn):
    """A token identifies this actual operation, not an exception object."""
    token=object();previous=ET.CURRENT_OPERATION.set(token);failed=False
    try:return fn()
    except BaseException as error:
        failed=True;state=ET.storage(error);carrier=state.get('_private_owned_errors')
        if state.get('_workflow_operation') is token and type(carrier) is ET._Carrier:
            ET.absorb(owner,step,carrier.owner)
        else:ET.record(owner,step,error)
    finally:
        ET.CURRENT_OPERATION.reset(previous)
        if failed:raised(owner)
def cleanup(owner,step,fn):
    try:call(owner,step,fn)
    except BaseException:pass
def exists(p):
    try:p.lstat();return True
    except FileNotFoundError:return False
def read(p,limit=LIMIT):
    p=Path(p);owner=Owner();fd=None;result=None
    try:
        if not p.is_absolute() or p.resolve()!=p:raise Halt('READ_PATH')
        fd=call(owner,'open',lambda:os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK));s=call(owner,'fstat',lambda:os.fstat(fd))
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_size>limit:raise Halt('READ_OBJECT')
        parts=[];n=0
        while n<=limit:
            b=call(owner,'read',lambda:os.read(fd,min(65536,limit+1-n)))
            if not b:break
            n+=len(b);parts.append(b)
        result=b''.join(parts)
        if n!=s.st_size or n>limit:raise Halt('READ_SIZE')
    except BaseException as error:
        if owner.primary is None:ET.record(owner,'read_validation',error)
    finally:
        if fd is not None:cleanup(owner,'read_close_UNKNOWN',lambda:os.close(fd))
    raised(owner);return result
def checked(r):
    if type(r['size']) is not int or not 0<=r['size']<=33554432:raise Halt('SOURCE_CAP')
    b=read(Path(r['path']),r['size'])
    if len(b)!=r['size'] or digest(b)!=r['sha256']:raise Halt('BOUND_SOURCE')
    return b
def reference(p):
    b=read(p);return {'path':str(p),'sha256':digest(b),'size':len(b)}
def publish(p,value):
    p=Path(p);temp=p.with_name(p.name+'.pending');owner=Owner();fd=None
    try:
        b=encode(value)
        if len(b)>LIMIT:raise Halt('PUBLICATION_CAP')
        fd=call(owner,'create',lambda:os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600));n=0
        while n<len(b):
            count=call(owner,'write',lambda:os.write(fd,b[n:]))
            if count<=0:raise OSError('SHORT_WRITE')
            n+=count
        call(owner,'fsync',lambda:os.fsync(fd))
    except BaseException as error:
        if owner.primary is None:ET.record(owner,'publication_validation',error)
    finally:
        if fd is not None:cleanup(owner,'publication_close_UNKNOWN',lambda:os.close(fd))
    raised(owner)
    call(owner,'provisional_link',lambda:os.link(temp,p,follow_symlinks=False))
def object_matches(p,identity,directory=False):
    s=p.lstat()
    if p.resolve()!=p or (not stat.S_ISDIR(s.st_mode) if directory else not stat.S_ISREG(s.st_mode)) or [s.st_dev,s.st_ino]!=identity or s.st_uid!=os.getuid():raise Halt('STATE_OBJECT')
def binding(expected):
    b=read(HERE/'binding.json')
    if digest(b)!=expected:raise Halt('BINDING_HASH')
    cfg=json.loads(b)
    if cfg['entry']['path']!=str(HERE/'finite_dispatch.py'):raise Halt('ENTRY_PATH')
    for p in cfg['sources']:checked(p)
    checked(cfg['entry']);checked(cfg['python']);checked(cfg['collector'])
    registry=json.loads(checked(cfg['registration']))
    return cfg,registry
def admit(path,expected,bound):
    cfg,registry=binding(bound)
    matches=[(w,i,s) for w in registry['workflows'] for i,s in enumerate(w['steps']) if s['plan']['path']==str(path) and s['plan']['sha256']==expected]
    if len(matches)!=1:raise Halt('UNREGISTERED_STEP')
    w,i,s=matches[0];plan=json.loads(checked(s['plan']))
    if len(plan['cases'])!=1 or plan['cases'][0]['id']!='0':raise Halt('STEP_SHAPE')
    return cfg,w,i,s,plan
class Stream:
    def __init__(self,p):self.file=p.open('xb');self.count=0
    def write(self,s):
        b=s.encode('utf-8');self.count+=len(b)
        if self.count>LIMIT:raise Halt('STREAM_CAP')
        self.file.write(b);return len(s)
    def flush(self):self.file.flush()
    def close(self):
        f=self.file
        if f is None:return
        self.file=None;owner=Owner()
        cleanup(owner,'stream_flush',lambda:f.flush());cleanup(owner,'stream_fsync',lambda:os.fsync(f.fileno()));cleanup(owner,'stream_close_UNKNOWN',lambda:f.close());raised(owner)
def case_commit(root,index,step):
    plan=json.loads(checked(step['plan']));case=plan['cases'][0];h=digest(encode(case));folder=root/('step-'+str(index))
    for p in [*plan['pins'],*case.get('pins',[]),case['script'],case['assessor']]:checked(p)
    if json.loads(read(folder/'attempt.json'))!={'plan':step['plan'],'case':h,'index':index}:raise Halt('ATTEMPT_BINDING')
    raw=reference(folder/'raw.json');assessment=reference(folder/'assessment.json');a=json.loads(checked(assessment));r=json.loads(checked(raw));commit=json.loads(read(folder/'PASS.json'))
    if commit!={'plan':step['plan'],'case':h,'raw':raw,'assessment':assessment}:raise Halt('CASE_COMMIT')
    if a['PASS'] is not True or a['case']!=h or a['raw_sha256']!=raw['sha256'] or r['case']!=h:raise Halt('ASSESSMENT_BINDING')
    for name in ('stdout','stderr'):checked(r[name])
    return reference(folder/'PASS.json')
def collector_plan(cfg,step,bound):
    c=step['collection'];argv=[cfg['python']['path'],'-B',c['worker']['path'],step['plan']['path'],step['plan']['sha256'],bound]
    return {'argv':argv,'cwd':str(HERE),'output':c['output'],'work_seconds':c['work_seconds'],'outer_seconds':c['outer_seconds'],'daemon_pid':cfg['daemon_pid'],'pins':[cfg['entry'],*cfg['sources'],cfg['registration'],cfg['python'],cfg['collector'],c['worker'],step['plan'],reference(HERE/'binding.json')],'environment':{},'effects':c['effects']}
def accepted(cfg,w,index,bound):
    """Read-only authoritative conjunction, after exact child terminal/streams."""
    root=Path(w['state']);step=w['steps'][index];expected=collector_plan(cfg,step,bound);out=Path(expected['output'])
    if json.loads(read(out.parent/(out.name+'-plan.json')))!=expected:raise Halt('COLLECTOR_PLAN')
    t=json.loads(read(out/'terminal.json'));intent=json.loads(read(out/'launch-intent.json'))
    if not (t['argv']==expected['argv'] and t['cwd']==str(HERE) and t['exit']==0 and t['primary'] is None and not t['secondaries'] and t['physical_collection'] is True and t['within_original_end'] is True and t['reaped'] is True and t['group_absent'] is True and t['pipes_closed'] is True and t['eof']==['stderr','stdout'] and t['children']==1 and t['pipes']==2 and t['pid']==t['group'] and t['pid']!=cfg['daemon_pid'] and t['start']<t['finished']<t['original_end'] and t['original_end']-t['start']<=expected['outer_seconds']+1e-6):raise Halt('UNACCEPTED_TERMINAL')
    if intent!={'argv':expected['argv'],'cwd':str(HERE),'start':t['start'],'work_end':t['work_end'],'end':t['original_end']}:raise Halt('LAUNCH_BINDING')
    stdout=read(out/'stdout');stderr=read(out/'stderr')
    if len(stdout)!=t['bytes']['stdout'] or len(stderr)!=t['bytes']['stderr'] or stderr:raise Halt('TERMINAL_STREAMS')
    final=json.loads(read(root/'entries'/str(index).zfill(3)/'FINALIZED.json'))
    provisional=reference(root/'entries'/str(index).zfill(3)/'COMPLETE.json');commit=case_commit(root,index,step)
    expected_final={'state':'FINALIZED','workflow':w['id'],'binding':bound,'index':index,'provisional':provisional,'case_commit':commit,'lock_release':'CONFIRMED','replay':False}
    if final!=expected_final:raise Halt('UNFINALIZED_CHILD')
    record=json.loads(checked(provisional))
    if record!={'workflow':w['id'],'binding':bound,'index':index,'case_commit':commit,'authority':'PROVISIONAL_ONLY'}:raise Halt('PROVISIONAL_BINDING')
    return {'state':'ACCEPTED','terminal':reference(out/'terminal.json'),'finalized':reference(root/'entries'/str(index).zfill(3)/'FINALIZED.json'),'stdout':reference(out/'stdout'),'case_commit':commit,'replay':False}
def execute(root,index,step,plan):
    folder=root/('step-'+str(index));folder.mkdir(mode=0o700);owner=Owner();out=err=None;case=plan['cases'][0];h=digest(encode(case))
    try:
        call(owner,'attempt',lambda:publish(folder/'attempt.json',{'plan':step['plan'],'case':h,'index':index}))
        for p in [*plan['pins'],*case.get('pins',[]),case['script'],case['assessor']]:call(owner,'source',lambda p=p:checked(p))
        out=call(owner,'stdout_acquire',lambda:Stream(folder/'stdout'));err=call(owner,'stderr_acquire',lambda:Stream(folder/'stderr'));argv=sys.argv
        def invoke():
            try:runpy.run_path(case['script']['path'],run_name='__main__');return 0
            except SystemExit as exit:
                if exit.code is None:return 0
                if type(exit.code) is int:return exit.code
                raise Halt('NONINTEGER_EXIT')
        try:
            sys.argv=[case['script']['path'],*case['argv']]
            with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):code=call(owner,'case',invoke)
        finally:sys.argv=argv
        call(owner,'stdout_close',out.close);out=None;call(owner,'stderr_close',err.close);err=None
        call(owner,'raw',lambda:publish(folder/'raw.json',{'case':h,'exit':code,'stdout':reference(folder/'stdout'),'stderr':reference(folder/'stderr')}));raw=reference(folder/'raw.json')
        def assess():return runpy.run_path(case['assessor']['path'])['assess'](json.loads(checked(raw)),case)
        result=call(owner,'assessment',assess)
        if type(result) is not dict or set(result)!={'PASS','checks'} or type(result['PASS']) is not bool or type(result['checks']) is not dict:raise Halt('MALFORMED_ASSESSMENT')
        call(owner,'assessment_publish',lambda:publish(folder/'assessment.json',{'case':h,'raw_sha256':raw['sha256'],**result}))
        if not result['PASS']:raise Halt('NEGATIVE_ASSESSMENT')
        call(owner,'case_pass',lambda:publish(folder/'PASS.json',{'plan':step['plan'],'case':h,'raw':raw,'assessment':reference(folder/'assessment.json')}))
    except BaseException as error:
        if owner.primary is None:ET.record(owner,'case_validation',error)
    finally:
        for stream in (out,err):
            if stream is not None:cleanup(owner,'collection',stream.close)
    raised(owner)
def run(path,expected,bound):
    cfg,w,index,step,plan=admit(path,expected,bound);root=Path(w['state']);object_matches(root,w['object'],True)
    owner=Owner();lock=None;acquired=False;reservation=None;result=None
    try:
        lock=call(owner,'lock_open',lambda:os.open(root/'lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK));s=call(owner,'lock_stat',lambda:os.fstat(lock))
        if [s.st_dev,s.st_ino]!=w['lock_object']:raise Halt('LOCK_OBJECT')
        call(owner,'lock_acquire',lambda:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB));acquired=True
        if json.loads(call(owner,'state_binding',lambda:read(root/'binding.json')))!=w:raise Halt('STATE_BINDING')
        # No writes while an earlier valid owner is awaiting its collected result.
        for prior in range(index):call(owner,'predecessor',lambda prior=prior:accepted(cfg,w,prior,bound))
        folder=root/'entries'/str(index).zfill(3)
        if exists(folder):
            result=call(owner,'repeat_status',lambda:accepted(cfg,w,index,bound))
        else:
            # Any reservation for a future step is inconsistent/unresolved.
            if any(int(p.name)>=index for p in (root/'entries').iterdir()):raise Halt('UNRESOLVED_RESERVATION')
            call(owner,'reserve',lambda:folder.mkdir(mode=0o700));reservation=folder
            # An acquired invocation owns only this attempt's report, also after
            # uncertain lock release. It never writes shared root failure state.
            call(owner,'reserved_state_read',lambda:read(root/'binding.json'))
            call(owner,'execute',lambda:execute(root,index,step,plan));commit=call(owner,'case_readback',lambda:case_commit(root,index,step))
            call(owner,'provisional_complete',lambda:publish(folder/'COMPLETE.json',{'workflow':w['id'],'binding':bound,'index':index,'case_commit':commit,'authority':'PROVISIONAL_ONLY'}))
            result={'state':'FINALIZED','workflow':w['id'],'binding':bound,'index':index,'provisional':reference(folder/'COMPLETE.json'),'case_commit':commit,'lock_release':'CONFIRMED','replay':False}
    except BaseException as error:
        if owner.primary is None:ET.record(owner,'workflow_validation',error)
    finally:
        if lock is not None:
            # Invalidate local responsibility before the one release attempt.
            fd=lock;lock=None;acquired=False;cleanup(owner,'lock_release_UNKNOWN',lambda:os.close(fd))
        if owner.primary is not None and reservation is not None:
            cleanup(owner,'owned_failure_publication',lambda:publish(reservation/'HALTED.json',{'state':'FAILED','errors':owner.wire(),'lock_release':'UNKNOWN_IF_RELEASE_ERROR','authority':'NONE'}))
    raised(owner);return result
def deliver(result):
    # This record is still provisional until this exact process exits0 and its
    # registered outer owner collects it. Direct case stdout remains retained.
    if result['state']=='FINALIZED':
        publish(Path(result['provisional']['path']).parent/'FINALIZED.json',result)
    print(encode(result).decode(),end='')
def main():
    try:
        result=run(sys.argv[1],sys.argv[2],sys.argv[3]);deliver(result)
    except BaseException as error:
        # Only inert projection; original trusted identity remains in run().
        owner=Owner();ET.capture(owner,'entry',error);print(encode({'state':'FAILED','errors':owner.wire()}).decode(),end='');return 1
    return 0
if __name__=='__main__':sys.exit(main())
