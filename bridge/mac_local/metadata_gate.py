"""Fixed TEST_ONLY metadata ownership protocol; never an executable adapter.

Only the validated isolated Runner enters this context. The parent retains
normal Popen/wait semantics; the independent owner escrows raw stream readers
and forwards bytes so it can finish collection after an intermediate death.
"""
import array, ctypes, hashlib, json, math, os, socket, stat, subprocess, sys, time, _thread

PROTOCOL='AIEB_METADATA_GATE_V1'
MAX_CHILDREN=2048
MAX_STREAM=262144
REAL_POPEN=subprocess.Popen

class GateError(RuntimeError):pass
def require(value, code):
    if not value:raise GateError(code)
def retain(primary,later):
    storage=BaseException.__dict__['__dict__'].__get__(primary)
    kept=storage.get('metadata_gate_secondary',())
    if len(kept)<16:storage['metadata_gate_secondary']=kept+(later,)
    else:storage['metadata_gate_overflow']=storage.get('metadata_gate_overflow',0)+1
def encode(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def identity(pid):
    require(sys.platform=='darwin' and type(pid) is int and pid>1,'METADATA_PLATFORM_PID')
    # proc_bsdinfo ABI; birth and kernel parent/group, never supplied-PID trust.
    class Info(ctypes.Structure):
        _fields_=[('flags',ctypes.c_uint32),('status',ctypes.c_uint32),('xstatus',ctypes.c_uint32),('pid',ctypes.c_uint32),('ppid',ctypes.c_uint32),('uid',ctypes.c_uint32),('gid',ctypes.c_uint32),('ruid',ctypes.c_uint32),('rgid',ctypes.c_uint32),('svuid',ctypes.c_uint32),('svgid',ctypes.c_uint32),('rfu',ctypes.c_uint32),('comm',ctypes.c_char*16),('name',ctypes.c_char*32),('nfiles',ctypes.c_uint32),('pgid',ctypes.c_uint32),('pjobc',ctypes.c_uint32),('e_tdev',ctypes.c_uint32),('e_tpgid',ctypes.c_uint32),('nice',ctypes.c_int32),('start_sec',ctypes.c_uint64),('start_usec',ctypes.c_uint64)]
    lib=ctypes.CDLL('/usr/lib/libproc.dylib',use_errno=True);i=Info()
    require(lib.proc_pidinfo(pid,3,0,ctypes.byref(i),ctypes.sizeof(i))==ctypes.sizeof(i),'METADATA_PROCESS_ABSENT')
    return {k:int(getattr(i,k)) for k in ('pid','ppid','uid','pgid','start_sec','start_usec')}
def channel_object(fd):
    require(type(fd) is int and fd>2,'METADATA_CHANNEL_FD');s=os.fstat(fd)
    require(stat.S_ISSOCK(s.st_mode) and s.st_uid==os.getuid(),'METADATA_CHANNEL_OBJECT')
    return {'fd':fd,'dev':s.st_dev,'ino':s.st_ino,'uid':s.st_uid}
def binding():
    """Data preparation only; validation/owner acknowledgment supplies admission."""
    fd=int(os.environ['AIOS_HARD_FD']);owner=json.loads(os.environ['AIOS_HARD_OWNER'])
    require(identity(owner['pid'])==owner,'METADATA_OWNER_CHANGED')
    return {'protocol':PROTOCOL,'channel':channel_object(fd),'parent':identity(os.getpid()),'owner':owner,'max_children':MAX_CHILDREN,'stream_cap':MAX_STREAM}
def shape(value):
    require(type(value) is dict and set(value)=={'protocol','channel','parent','owner','max_children','stream_cap'},'METADATA_SCHEMA')
    require(value['protocol']==PROTOCOL,'METADATA_PROTOCOL')
    for who in ('parent','owner'):
        r=value[who];require(type(r) is dict and set(r)=={'pid','ppid','uid','pgid','start_sec','start_usec'} and all(type(x) is int for x in r.values()),'METADATA_IDENTITY_SCHEMA')
    r=value['channel'];require(type(r) is dict and set(r)=={'fd','dev','ino','uid'} and all(type(x) is int for x in r.values()),'METADATA_CHANNEL_SCHEMA')
    require(type(value['max_children']) is int and 1<=value['max_children']<=MAX_CHILDREN and type(value['stream_cap']) is int and 1<=value['stream_cap']<=MAX_STREAM,'METADATA_CAP')
def legal(argv):
    return type(argv) in (list,tuple) and (list(argv)==['/usr/sbin/sysctl','-n','kern.boottime'] or len(argv)==9 and argv[:2]==['/bin/ps','-p'] and type(argv[2]) is str and argv[2].isdigit() and argv[3:]==['-o','uid=','-o','lstart=','-o','command='])
class Gate:
    def __init__(self,context):
        self.ctx=context;self.value=context.value['supervision'];shape(self.value)
        self.end=context.local_end;self.count=0;self.channel=None;self.installed=False
        self.requests=[];self.cleanup_unknown=[]
    def remaining(self):
        require(math.isfinite(self.end) and time.monotonic()<self.end,'METADATA_ORIGINAL_END')
        return self.end-time.monotonic()
    def request(self,value,fds):
        self.remaining();rights=array.array('i',fds)
        self.channel.sendmsg([encode(value)],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,rights)])
    def receive(self,endpoint):
        endpoint.settimeout(self.remaining());b=endpoint.recv(4096)
        require(b==b'ACK','METADATA_ACK');self.remaining()
    def __enter__(self):
        from . import isolated_runner as X
        require(type(self.ctx) is X.Context and self.ctx.value['kind']==X.KIND,'METADATA_VALIDATED_CONTEXT')
        # Context is produced by load only; recheck admitted layout and binding.
        require(self.ctx.layout.test is True and self.ctx.layout.system==self.ctx.fixture and self.ctx.config['root']==str(self.ctx.fixture/'domain'),'METADATA_ROOT')
        self.ctx.assert_config(self.ctx.config,self.ctx.layout)
        require(self.ctx.value['source_sha256']==self.ctx.config['source_sha256'],'METADATA_SOURCE')
        value=self.value;self.remaining();require(_thread._count()==0 and subprocess.Popen is REAL_POPEN,'METADATA_FOREIGN_LAUNCH_OWNER')
        require(identity(os.getppid())==value['parent'] and identity(value['owner']['pid'])==value['owner'],'METADATA_PARENT_OWNER')
        require(channel_object(value['channel']['fd'])==value['channel'],'METADATA_CHANNEL_REPLACED')
        a=b=None
        try:
            try:
                duplicate=os.dup(value['channel']['fd'])
                try:self.channel=socket.socket(fileno=duplicate)
                except BaseException as original:
                    try:os.close(duplicate)
                    except BaseException as later:
                        self.cleanup_unknown.append(duplicate);retain(original,later)
                    raise
                require(self.channel.family==socket.AF_UNIX and self.channel.type==socket.SOCK_DGRAM,'METADATA_CHANNEL_TYPE')
                a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
                self.request({'kind':'runner_bind','pid':os.getpid(),'parent':os.getppid(),'input':str(self.ctx.input_path),'sha256':self.ctx.input_sha256,'config':str(self.ctx.config_path),'source':self.ctx.value['source_sha256'],'supervision':value},[a.fileno()]);self.receive(b)
            finally:
                primary=sys.exc_info()[1];original=primary
                endpoints=(a,b);a=b=None
                for endpoint in endpoints:
                    if endpoint is None:continue
                    fd=endpoint.fileno()
                    try:endpoint.close()
                    except BaseException as later:
                        self.cleanup_unknown.append(fd)
                        if primary is None:primary=later
                        else:retain(primary,later)
                if primary is not None and original is None:raise primary
        except BaseException as original:
            # Covers body AND bind-finally: failed __enter__ has no __exit__.
            channel=self.channel;self.channel=None
            if channel is not None:
                fd=channel.fileno()
                try:channel.close()
                except BaseException as later:
                    self.cleanup_unknown.append(fd);retain(original,later)
            raise
        subprocess.Popen=self.launch;self.installed=True;return self
    def preexec(self,endpoint,token):
        endpoint.send(encode({'kind':'begin','token':token,'pid':os.getpid(),'parent':os.getppid()}));self.receive(endpoint)
        endpoint.send(encode({'kind':'commit','token':token,'pid':os.getpid()}));self.receive(endpoint);endpoint.close()
    def launch(self,argv,*args,**kw):
        self.remaining();require(_thread._count()==0 and legal(argv),'METADATA_ARGV')
        require(not args and set(kw)<= {'stdin','stdout','stderr','bufsize','close_fds','restore_signals'} and kw.get('stdout')==subprocess.PIPE and kw.get('stderr')==subprocess.PIPE and kw.get('stdin') is None and kw.get('close_fds',True) is True and kw.get('restore_signals',True) is True and type(kw.get('bufsize',-1)) is int,'METADATA_LAUNCH_SHAPE')
        self.count+=1;require(self.count<=self.value['max_children'],'METADATA_CHILD_CAP')
        token=str(os.getpid())+':'+str(self.count);a=b=None;p=None
        raw=[];proxy=[];openfds=set()
        try:
            a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
            for pairs in (raw,proxy):
                for _ in range(2):
                    pair=os.pipe();pairs.append(pair);openfds.update(pair)
            self.request({'kind':'metadata_offer','token':token,'parent':os.getpid(),'argv':list(argv),'stream_cap':self.value['stream_cap']},[a.fileno(),raw[0][0],raw[1][0],proxy[0][1],proxy[1][1]])
            self.receive(b) # owner has escrow descriptors before the child exists
            options=dict(kw);options.update(stdout=raw[0][1],stderr=raw[1][1],preexec_fn=lambda:self.preexec(b,token))
            p=REAL_POPEN(argv,**options)
            p.stdout=os.fdopen(proxy[0][0],'rb',buffering=0);openfds.remove(proxy[0][0])
            p.stderr=os.fdopen(proxy[1][0],'rb',buffering=0);openfds.remove(proxy[1][0])
            self.requests.append({'pid':p.pid,'argv':list(argv),'token':token});return p
        finally:
            # Once-only release. The independent owner retains duplicate raw
            # readers/forward writers and the child identity after fork.
            first=sys.exc_info()[1];original=first
            for fd in tuple(openfds):
                try:os.close(fd)
                except BaseException as e:
                    self.cleanup_unknown.append(fd)
                    if first is None:first=e
                    else:retain(first,e)
            for endpoint in (a,b):
                if endpoint is None:continue
                fd=endpoint.fileno()
                try:endpoint.close()
                except BaseException as later:
                    self.cleanup_unknown.append(fd)
                    if first is None:first=later
                    else:retain(first,later)
            if first is not None and p is not None:
                # A failed finalizer cancels the return: caller never acquires
                # these wrapped readers. Detach each before its one release.
                for name in ('stdout','stderr'):
                    stream=getattr(p,name,None);setattr(p,name,None)
                    if stream is None:continue
                    fd=stream.fileno()
                    try:stream.close()
                    except BaseException as later:
                        self.cleanup_unknown.append(fd);retain(first,later)
            if first is not None and original is None:raise first
    def __exit__(self,kind,error,tb):
        if self.installed:subprocess.Popen=REAL_POPEN;self.installed=False
        if self.channel is not None:
            channel=self.channel;self.channel=None
            fd=channel.fileno()
            try:channel.close()
            except BaseException as later:
                self.cleanup_unknown.append(fd)
                if error is None:raise
                retain(error,later)
        return False
