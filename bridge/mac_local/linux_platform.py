"""Narrow Linux interfaces: ext4 opened-object identity and user systemd.

No block-device access, mount changes, privilege escalation or identity fallback.
See docs/PLATFORMS.md for capability and independent validation requirements.
"""
import ctypes,fcntl,json,os,re,stat,struct,subprocess,sys,uuid
from pathlib import Path
from .local import Rejected

LIB=ctypes.CDLL(None,use_errno=True)

def require_linux():
    if sys.platform!='linux' or ctypes.sizeof(ctypes.c_void_p)!=8:raise Rejected('Linux 64-bit capability required')

def persistent_fd(fd,path):
    require_linux();before=os.fstat(fd)
    fs=ctypes.create_string_buffer(256);fn=LIB.fstatfs;fn.argtypes=[ctypes.c_int,ctypes.c_void_p];fn.restype=ctypes.c_int
    if fn(fd,fs)!=0 or struct.unpack_from('=q',fs.raw)[0]!=0xEF53:raise Rejected('Linux native identity requires ext4; no overlay/tmpfs/network fallback')
    # Linux UAPI fsuuid2 is one length byte plus 16 UUID bytes. Generic ioctl
    # reads the superblock belonging to THIS fd, not an independently named disk.
    try:raw=fcntl.ioctl(fd,0x80111500,bytes(17))
    except OSError as e:raise Rejected('FS_IOC_GETFSUUID unavailable on this kernel/filesystem') from e
    if raw[0]!=16 or raw[1:]==bytes(16):raise Rejected('Missing filesystem UUID')
    class Handle(ctypes.Structure):
        _fields_=[('size',ctypes.c_uint),('kind',ctypes.c_int),('data',ctypes.c_ubyte*128)]
    handle=Handle();handle.size=128;mount=ctypes.c_int()
    fn=getattr(LIB,'name_to_handle_at',None)
    if fn is None:raise Rejected('name_to_handle_at unavailable')
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_void_p,ctypes.POINTER(ctypes.c_int),ctypes.c_int];fn.restype=ctypes.c_int
    if fn(fd,b'',ctypes.byref(handle),ctypes.byref(mount),0x1000)!=0:raise Rejected('Persistent file handle unavailable: errno '+str(ctypes.get_errno()))
    if not 0<handle.size<=128 or handle.kind<=0:raise Rejected('Invalid filesystem handle')
    # Mount ID is only current context, never a persistent volume identifier.
    info=Path('/proc/self/fdinfo/'+str(fd)).read_text()
    ids=re.findall(r'^mnt_id:\s*(\d+)$',info,re.M)
    if ids!=[str(mount.value)] or os.readlink('/proc/self/fd/'+str(fd))!=str(path):raise Rejected('Linux FD/mount/path correlation differs')
    rows=[line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines() if line.split()[0]==str(mount.value)]
    if len(rows)!=1:raise Rejected('Mount correlation unavailable')
    row=rows[0];separator=row.index('-')
    if row[separator+1]!='ext4' or row[3]!='/' or row[2]!=str(os.major(before.st_dev))+':'+str(os.minor(before.st_dev)):raise Rejected('Only direct ext4 mounts supported; aliases/bind mounts rejected')
    after=os.fstat(fd)
    if (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino):raise Rejected('Runtime mount/object changed')
    return {'schema':3,'filesystem':'linux-ext4','volume_uuid':str(uuid.UUID(bytes=raw[1:])),
            'handle_type':handle.kind,'handle':bytes(handle.data[:handle.size]).hex(),'path':str(path),
            'uid':before.st_uid,'type':'directory' if stat.S_ISDIR(before.st_mode) else 'file'}

def boot_identity():
    require_linux()
    with Path('/proc/sys/kernel/random/boot_id').open('r',encoding='ascii') as stream:
        raw=stream.read(64)
    if len(raw)==64:raise Rejected('Boot identity exceeds read bound')
    return str(uuid.UUID(raw.strip()))

def process_identity(pid):
    require_linux()
    if type(pid) is not int or pid<=1:raise Rejected('Exact Linux PID required')
    path=Path('/proc')/str(pid)
    try:
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            def read(name):
                f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
                try:
                    data=os.read(f,1048577)
                    if len(data)>1048576:raise Rejected('Process data bound exceeded')
                    return data
                finally:os.close(f)
            def stamp():
                raw=read('stat').decode();tail=raw[raw.rfind(')')+2:].split()
                if int(raw[:raw.index(' ')])!=pid or tail[0] in ('Z','X'):raise Rejected('Exited Linux process')
                return tail[19]  # field22, starttime ticks from boot
            first=stamp();status=read('status').decode();uids=re.findall(r'^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)',status,re.M)
            if uids!=[(str(os.getuid()),)*4]:raise Rejected('Foreign process owner')
            argv=read('cmdline').split(b'\0')
            if argv[-1]!=b'' or not argv[0]:raise Rejected('Missing process argv')
            args=[v.decode() for v in argv[:-1]]
            if any(any(c.isspace() for c in arg) for arg in args):raise Rejected('Ambiguous Linux process argv')
            exe=os.readlink('exe',dir_fd=fd)
            if exe!=args[0] or first!=stamp() or path.stat().st_ino!=os.fstat(fd).st_ino:raise Rejected('Process incarnation/executable changed')
            return boot_identity()+':'+first+' '+' '.join(args)
        finally:os.close(fd)
    except OSError as e:raise Rejected('Linux process unavailable') from e


def token(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_./:@+,-]+',value):raise Rejected('Linux service requires unambiguous literal paths/arguments')
    return value

def encode_unit(value):
    # Keep the normalized legacy field contract internal; the actual Linux file
    # is a systemd user unit and every byte must round-trip to this renderer.
    args=[token(x) for x in value['ProgramArguments']]
    data=json.dumps(value,sort_keys=True,separators=(',',':'))
    lines=['# AIEB '+data,'[Unit]','Description=AI Engineering OS owned bridge','[Service]','Type=exec',
           'ExecStart='+ ' '.join(args),'WorkingDirectory='+token(value['WorkingDirectory']),
           'StandardOutput=append:'+token(value['StandardOutPath']),'StandardError=append:'+token(value['StandardErrorPath']),
           'Restart=always','RestartSec=30','TimeoutStopSec=15','KillMode=control-group','KillSignal=SIGTERM','SendSIGKILL=no','SendSIGHUP=no','[Install]','WantedBy=default.target','']
    return '\n'.join(lines).encode()

def decode_unit(raw):
    try:value=json.loads(raw.splitlines()[0].decode().removeprefix('# AIEB '))
    except (ValueError,IndexError) as e:raise Rejected('Malformed owned unit') from e
    if encode_unit(value)!=raw:raise Rejected('Changed/foreign unit directives')
    return value

def cgroup_empty(group):
    """Read cgroup-v2 populated (includes descendants), pinned to the same tree.

    No process killing, permission changes, cgroup creation or PID-only fallback.
    """
    require_linux()
    parts=group.split('/')
    if not group.startswith('/') or any(x in ('','.', '..') for x in parts[1:]):raise Rejected('Invalid owned cgroup path')
    descriptors=[];edges=[]
    try:
        root=os.open('/sys/fs/cgroup',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);descriptors.append(root)
        fs=ctypes.create_string_buffer(256);fn=LIB.fstatfs;fn.argtypes=[ctypes.c_int,ctypes.c_void_p];fn.restype=ctypes.c_int
        if fn(root,fs)!=0 or struct.unpack_from('=q',fs.raw)[0]!=0x63677270:raise Rejected('Actual cgroup-v2 mount required')
        fd=root;missing=False
        for name in parts[1:]:
            try:child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            except FileNotFoundError:missing=True;break
            descriptors.append(child);edges.append((fd,name,os.fstat(child)));fd=child
        if missing:empty=True
        else:
            f=os.open('cgroup.events',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
            try:raw=os.read(f,4097)
            finally:os.close(f)
            if len(raw)>4096:raise Rejected('Cgroup output bound exceeded')
            rows=[line.split() for line in raw.decode().splitlines()]
            populated=[r[1] for r in rows if len(r)==2 and r[0]=='populated']
            if populated not in (['0'],['1']):raise Rejected('Cgroup populated status unavailable')
            empty=populated==['0']
        for parent,name,st in edges:
            current=os.stat(name,dir_fd=parent,follow_symlinks=False)
            if (st.st_dev,st.st_ino)!=(current.st_dev,current.st_ino):raise Rejected('Cgroup object changed during observation')
        current=os.stat('/sys/fs/cgroup',follow_symlinks=False)
        if (current.st_dev,current.st_ino)!=(os.fstat(root).st_dev,os.fstat(root).st_ino):raise Rejected('Cgroup mount changed')
        return empty
    except OSError as error:raise Rejected('Cgroup disposition unavailable; preserve unknown outcome') from error
    finally:
        for fd in reversed(descriptors):os.close(fd)

class SystemdUser:
    production=True
    def __init__(self,config=None):self.config=config
    def call(self,operation,target,*,timeout=15):
        require_linux()
        from .lifecycle import coordinator_mutation
        if operation!='print':coordinator_mutation(self)
        if operation not in ('print','bootstrap','kickstart','bootout'):raise Rejected('Unsupported systemd operation')
        if not self.config:raise Rejected('Exact Linux configuration required')
        c=self.config;label='ai.engineeringos.linuxbridge.'+c['domain_id'];name=label+'.service';path=Path(c['service']['launchagents'])/name
        if target not in (label,str(path)):raise Rejected('Foreign Linux service target')
        # Restart could overlap an old cgroup when SIGKILL escalation is disabled.
        # The controller must complete stop+writer confirmation before new start.
        if operation=='kickstart':raise Rejected('Linux restart requires confirmed stop and separate start')
        import time
        deadline=time.monotonic()+timeout
        def run(args):
            left=deadline-time.monotonic()
            if left<=0:raise Rejected('Systemd observation deadline; outcome unknown')
            try:cp=subprocess.run(['/usr/bin/systemctl','--user',*args],capture_output=True,timeout=left,check=False)
            except (OSError,subprocess.TimeoutExpired) as e:raise Rejected('User systemd unavailable/unknown result') from e
            if time.monotonic()>=deadline:raise Rejected('Systemd result arrived after deadline; outcome unknown')
            if len(cp.stdout)+len(cp.stderr)>1048576:raise Rejected('systemd output bound exceeded')
            return cp
        if operation=='print':
            fields='Id,LoadState,ActiveState,MainPID,FragmentPath,ExecStart,InvocationID,DropInPaths,ControlGroup,KillMode,KillSignal,SendSIGKILL,SendSIGHUP,TimeoutStopUSec'
            def observe():
                cp=run(['show',name,'--no-pager','--property='+fields]);props={}
                for line in cp.stdout.decode().splitlines():
                    key,sep,value=line.partition('=')
                    if not sep or key in props:raise Rejected('Malformed systemd properties')
                    props[key]=value
                if cp.returncode not in (0,4) or props.get('Id')!=name:raise Rejected('Cannot prove exact user manager/unit status')
                return cp,props
            cp,props=observe()
            group='/user.slice/user-'+str(os.getuid())+'.slice/user@'+str(os.getuid())+'.service/app.slice/'+name
            inactive=props.get('ActiveState') in ('inactive','failed') and props.get('MainPID')=='0'
            missing=props.get('LoadState')=='not-found'
            if props.get('ControlGroup') not in ('',group):raise Rejected('Foreign cgroup path')
            if missing:
                if not inactive or props.get('ControlGroup')!='':raise Rejected('Inconsistent missing unit')
            else:
                if cp.returncode:raise Rejected('Nonzero status cannot confirm a loaded Linux service')
                from .installation import argv
                args=argv(c);expected=' '.join(token(a) for a in args)
                exec_value=props.get('ExecStart','');pattern=r'^\{ path='+re.escape(args[0])+r' ; argv\[\]='+re.escape(expected)+r' ; (?:ignore_errors=no ;|flags= ;).+\}$'
                if props.get('LoadState')!='loaded' or props.get('FragmentPath')!=str(path) or props.get('DropInPaths') or not re.fullmatch(pattern,exec_value):raise Rejected('Foreign loaded systemd entry/drop-in')
                policy={'KillMode':'control-group','KillSignal':'15','SendSIGKILL':'no','SendSIGHUP':'no','TimeoutStopUSec':'15s'}
                if any(props.get(k)!=v for k,v in policy.items()):raise Rejected('Loaded systemd cooperative-stop policy changed')
                from .domain import OwnedTree
                unit=decode_unit(OwnedTree(path.parent).read(path.name))
                if unit['ProgramArguments']!=args:raise Rejected('Linux unit arguments differ')
            empty=cgroup_empty(group)
            absent=inactive and empty
            # A zero MainPID is insufficient: cgroup.events includes children.
            result={'returncode':1 if absent else 0,'absent':absent,'pid':None,'cgroup_empty':empty,'cgroup_path':group,'stdout':cp.stdout.decode(),'stderr':cp.stderr.decode()}
            if missing and not empty:raise Rejected('Missing unit retains owned cgroup processes')
            if not missing:result.update(plist_path=str(path),program=args[0],arguments=args)
            pid=props.get('MainPID','')
            if not pid.isdigit() or int(pid)==1:raise Rejected('Malformed Linux service PID')
            if int(pid)>1:
                if props.get('ControlGroup')!=group:raise Rejected('Running service cgroup differs')
                if empty:raise Rejected('Running PID contradicts empty cgroup')
                result['pid']=int(pid);result['invocation_id']=str(uuid.UUID(hex=props.get('InvocationID','')))
            elif not inactive and props.get('ActiveState') not in ('deactivating','activating'):raise Rejected('Linux service has no running PID')
            if absent:
                again,second=observe()
                if again.returncode!=cp.returncode or second!=props:raise Rejected('Systemd status changed during absence proof')
            return result
        # Recheck actual loaded policy/cgroup before any native mutation.
        before=self.call('print',label,timeout=max(.001,deadline-time.monotonic()))
        if operation=='bootstrap':
            if not before['absent']:raise Rejected('Linux service/cgroup still active')
            from .installation import argv
            from .domain import OwnedTree
            if decode_unit(OwnedTree(path.parent).read(path.name))['ProgramArguments']!=argv(c):raise Rejected('Linux start unit differs')
        if operation=='bootout' and before['absent']:return {'returncode':0,'stdout':'','stderr':''}
        cp=run([{'bootstrap':'start','bootout':'stop'}[operation],name])
        return {'returncode':cp.returncode,'stdout':cp.stdout.decode(),'stderr':cp.stderr.decode()}
