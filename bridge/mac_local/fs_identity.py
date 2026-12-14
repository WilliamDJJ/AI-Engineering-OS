"""APFS persistent identity from one opened object; runtime dev/ino stays separate."""
import ctypes,errno,fcntl,hashlib,os,stat,struct,sys,uuid,unicodedata
from pathlib import Path, PosixPath
from contextlib import contextmanager
from .local import Rejected, has_name_alias, resolution_matches

class Attr(ctypes.Structure):
    _fields_=[('count',ctypes.c_uint16),('reserved',ctypes.c_uint16)]+[(n,ctypes.c_uint32) for n in ('common','volume','directory','file','fork')]

EXACT_OPEN_NAMES = True

LIB=ctypes.CDLL(None,use_errno=True)
if sys.platform=='darwin':
    LIB.fgetattrlist.argtypes=[ctypes.c_int,ctypes.POINTER(Attr),ctypes.c_void_p,ctypes.c_size_t,ctypes.c_ulong]
    LIB.fgetattrlist.restype=ctypes.c_int
    # Darwin exports the 64-bit layout under either of these SDK spellings.
    _fstatfs = getattr(LIB, 'fstatfs$INODE64', None) or LIB.fstatfs
    _fstatfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
    _fstatfs.restype = ctypes.c_int

def canonical(path):
    p=path if type(path) is PosixPath else Path(path)
    if not p.is_absolute() or '..' in p.parts or str(p)!=os.path.normpath(str(p)):raise Rejected('Exact absolute identity path required')
    # No arbitrary alias acceptance. macOS firmlinks (/Users) are traversed by
    # the kernel; symbolic /var and /tmp spellings must be canonicalized by caller.
    if not resolution_matches(p):raise Rejected('Identity path alias')
    return p

class IdentityViolation(Rejected):
    """Bounded guard evidence, with no path, file content or exception text."""
    def __init__(self,message,path,phase,changed,*,edge=None):
        super().__init__(message)
        self.diagnostic={'schema':1,'object_path_sha256':hashlib.sha256(os.fsencode(path)).hexdigest(),
                         'phase':phase,'changed_fields':sorted(changed)}
        if edge is not None:self.diagnostic['edge_index']=edge


def unsafe(st):
    fields=[]
    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):fields.append('type')
    if st.st_uid!=os.getuid():fields.append('owner')
    if stat.S_ISREG(st.st_mode) and st.st_nlink!=1:fields.append('file_links')
    if stat.S_ISDIR(st.st_mode) and st.st_mode&0o022:fields.append('directory_permissions')
    return fields


def retain_errors(primary, errors, count, field, label):
    """After release, retain bounded error references before optional formatting.

    No cleanup loop calls this. A finite reporting/attachment failure preserves
    the original exception via explicit cause; it cannot replace that primary.
    This is not an arbitrary allocation/asynchronous safety guarantee.
    """
    if not count:return
    retained=errors;prior_cause=primary.__cause__;prior_context=primary.__context__
    try:
        previous = getattr(primary, field, None)
        retained=errors if previous is None else (previous, errors)
        setattr(primary, field, retained)
        primary.verification_uncertain = True
        for index in range(count):
            error = errors[index]
            if error is not primary:primary.add_note(label + repr(error))
    except BaseException as diagnostic:
        # The retained arrays precede formatting. Preserve reporting failure even
        # when a custom add_note implementation fails; never retry resource close.
        try:
            BaseException.__setattr__(diagnostic,'verification_prior_cause',prior_cause)
            BaseException.__setattr__(diagnostic,'verification_prior_context',prior_context)
            BaseException.__setattr__(primary,field,retained)
            BaseException.__setattr__(primary,'verification_uncertain',True)
            BaseException.__setattr__(primary,'verification_reporting_error',diagnostic)
        except BaseException as attachment:
            raise primary from attachment
        raise primary from diagnostic


@contextmanager
def opened(path, *, exact_names=False):
    p=canonical(path);parents=[];primary=None
    parts=p.parts
    last=len(parts)-2
    fds=[None]*len(parts);close_errors=[None]*len(parts);owned_count=close_count=0
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY);fds[owned_count]=fd;owned_count+=1
    # Only this opened-object read lifetime owns these inventories. There is no
    # module/global cache and nothing survives close or a later opened() call.
    # A fresh full directory stamp proves whether the exit inventory can reuse
    # the entry's names; any namespace/owner/mode change requires a fresh list.
    name_stamps={}
    def stamp(parent):
        st=os.fstat(parent)
        return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_nlink,st.st_mtime_ns,st.st_ctime_ns)
    def names(parent,name):
        before=stamp(parent);key=unicodedata.normalize('NFC',name).casefold()
        if name_stamps.get((parent,name))==before:return
        entries=os.listdir(parent)
        if stamp(parent)!=before:raise Rejected('Directory namespace changed during name inventory')
        if has_name_alias(entries,name,key):
            raise Rejected('Case/Unicode path alias')
        name_stamps[(parent,name)]=before
    try:
        for i,name in enumerate(parts[1:]):
            parent=fd
            if exact_names:
                names(parent,name)
                if i==last and os.fstat(parent).st_uid!=os.getuid():raise Rejected('Foreign root')
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|(os.O_DIRECTORY if i<last else 0),dir_fd=parent);fds[owned_count]=fd;owned_count+=1;parents.append((parent,name,fd,os.fstat(fd)))
        st=os.fstat(fd)
        invalid=unsafe(st)
        if invalid:raise IdentityViolation('Unsafe identity object/type/owner/links/permissions',p,'entry',invalid)
        yield fd
        after=os.fstat(fd)
        changed=[name for name,left,right in (
            ('device',st.st_dev,after.st_dev),('inode',st.st_ino,after.st_ino),
            ('owner',st.st_uid,after.st_uid),('type',stat.S_IFMT(st.st_mode),stat.S_IFMT(after.st_mode))) if left!=right]
        # Directory link counts describe changing children on APFS. They are
        # not object identity. Files must still have exactly one link, and the
        # held directory must still be private. Every namespace edge is checked
        # below, so a removed/replaced directory cannot pass this distinction.
        changed=sorted(set(changed+unsafe(after)))
        if changed:raise IdentityViolation('Opened object changed',p,'exit',changed)
        for index,(parent,name,child,before) in enumerate(parents):
            if exact_names:names(parent,name)
            try:after=os.stat(name,dir_fd=parent,follow_symlinks=False)
            except OSError as error:
                if error.errno not in (errno.ENOENT,errno.ENOTDIR):raise
                raise IdentityViolation('Namespace edge changed during identity query',p,'namespace',['missing_edge'],edge=index) from error
            held=os.fstat(child)
            if stat.S_ISLNK(after.st_mode) or (after.st_dev,after.st_ino,stat.S_IFMT(after.st_mode))!=(before.st_dev,before.st_ino,stat.S_IFMT(before.st_mode)) or (held.st_dev,held.st_ino)!=(before.st_dev,before.st_ino):raise IdentityViolation('Namespace edge changed during identity query',p,'namespace',['namespace_identity'],edge=index)
    except BaseException as error:primary=error;raise
    finally:
        index=owned_count-1
        while index>=0:
            value=fds[index];fds[index]=None;index-=1
            try:os.close(value)
            except BaseException as error:
                close_errors[close_count]=error;close_count+=1
        if close_count:
            target=primary if primary is not None else close_errors[0]
            retain_errors(target,close_errors,close_count,'opened_close_errors','Opened close: ')
            if primary is None:raise target


def attrs(fd,common,volume,size):
    a=Attr(5,0,common,volume,0,0,0);buf=ctypes.create_string_buffer(size)
    if LIB.fgetattrlist(fd,ctypes.byref(a),buf,size,0x200)!=0:raise Rejected('Required Darwin identity metadata unavailable')
    if struct.unpack_from('=I',buf.raw)[0]!=size:raise Rejected('Unexpected identity attribute layout')
    return buf.raw[4:]

def persistent_fd(fd,path):
    if sys.platform=='linux':
        from .linux_platform import persistent_fd as linux_identity
        return linux_identity(fd,path)
    if sys.platform!='darwin' or ctypes.sizeof(ctypes.c_void_p)!=8:raise Rejected('Only native Darwin APFS identity supported')
    st=os.fstat(fd);fs=ctypes.create_string_buffer(2168)
    # Darwin SDK statfs64 layout: fstypename at offset72. Use the 64-bit symbol.
    if _fstatfs(fd,fs)!=0 or fs.raw[72:88].split(b'\0')[0]!=b'apfs':raise Rejected('APFS required; no identity fallback')
    volume_data=attrs(fd,0,0x80060000,52)
    caps=struct.unpack('=8I',volume_data[:32]);required=0x00020001
    if caps[0]&caps[4]&required!=required:raise Rejected('Persistent 64-bit APFS object IDs unavailable')
    volume=volume_data[32:]
    if volume==bytes(16):raise Rejected('Missing persistent volume UUID')
    raw=attrs(fd,0x02000200,0,28);sec,nsec,fileid=struct.unpack('=qqQ',raw)
    kernel=fcntl.fcntl(fd,50,bytes(1024)).split(b'\0')[0].decode()
    if Path(kernel)!=path or fileid!=st.st_ino:raise Rejected('FD/path/file-id correlation differs')
    after=os.fstat(fd)
    if (st.st_dev,st.st_ino)!=(after.st_dev,after.st_ino):raise Rejected('Runtime mount/object changed during identity query')
    return {'schema':2,'filesystem':'apfs','volume_uuid':str(uuid.UUID(bytes=volume)),
            'file_id':fileid,'birth_ns':sec*1000000000+nsec,'path':str(path),
            'type':'directory' if stat.S_ISDIR(st.st_mode) else 'file','uid':st.st_uid}

def persistent(path):
    p=canonical(path)
    with opened(p) as fd:return persistent_fd(fd,p)

def runtime(path):
    with opened(Path(path)) as fd:
        st=os.fstat(fd);return [st.st_dev,st.st_ino]

def matches(path,expected,contract=None):
    p=Path(path)
    if isinstance(expected,dict):return persistent(p)==expected
    if contract:
        entry=contract['objects'].get(str(p))
        return bool(entry and expected in entry['legacy'] and persistent(p)==entry['persistent'])
    # Legacy same-mount compatibility only. Cross-boot always needs the exact
    # reviewed enrollment; never accept by inode alone here.
    return runtime(p)==expected

def retained(path,expected,contract=None):
    if not matches(path,expected,contract):raise Rejected('Persistent object identity mismatch')
    return expected


# This private acquisition is called only by the source-bound recovery reader.
# Locators/provisional observations survive callbacks; no validated result does.
from contextvars import ContextVar
_NAMESPACE_ACTIVE = ContextVar('namespace_read_locator_scope', default=None)

class _NamespaceRead:
    FOLDERS = ('submissions', 'control', 'evolution', 'containment')
    CAPTURE_CONTROL_VALUES = 1
    MAX_DIRS = 64
    MAX_ENTRIES = 65536
    MAX_METADATA = 32 * 1024 * 1024
    MAX_FILES = 4096
    MAX_FILE = 1048576

    def __init__(self, root, check, endpoint, boundary=None):
        import time
        if _NAMESPACE_ACTIVE.get() is not None:raise Rejected('Nested namespace acquisition')
        self.root=canonical(root);self.check=check;self.endpoint=endpoint;self.boundary=boundary
        self.token=_NAMESPACE_ACTIVE.set(self)
        from collections import OrderedDict
        self.fds=OrderedDict();self.edges={};self.members={};self.absent=set();self.files={};self.identities={};self.ancestor_paths={};self.path_parts={}
        self.initial_files={};self.member_stamps={};self.control_values={};self.capture_controls=False;self.metadata=0;self.entries=0;self.limit=None;self.closed=False
        self.metrics={'max_directory_fds':0,'max_leaf_fds':0,'enumerations':0,
                      'content_reads':0,'content_bytes':0,'close_attempts':0,'evictions':0,'reopens':0}
        try:
            import resource
            soft,_=resource.getrlimit(resource.RLIMIT_NOFILE)
            with os.scandir('/dev/fd') as current:
                used=0
                for _ in current:
                    used+=1
                    if used>65536:raise Rejected('Open descriptor inventory bound')
            if soft!=resource.RLIM_INFINITY and used+self.MAX_DIRS+3+32>soft:raise Rejected('Namespace descriptor reserve unavailable')
            self._directory(self.root)
            self.paths=[]
            for folder in self.FOLDERS:
                path=self.root/folder
                if not self._exists(path):self.absent.add(path);continue
                self._walk(path)
            self.paths.sort(key=lambda path: (self.FOLDERS.index(path.relative_to(self.root).parts[0]), path))
        except BaseException as error:
            self.close(error);raise

    def _clock(self):
        import time
        from .health import CURRENT, HealthFailure
        b=CURRENT.get()
        if b is not None and time.monotonic()>=b.deadline:raise HealthFailure('CHECK_TIMEOUT')
        if self.limit is not None and time.monotonic()>=self.limit:
            raise HealthFailure('NAMESPACE_CLOSURE_TIMEOUT')

    def _call(self, fn, *args, **kwargs):
        self._clock();value=fn(*args,**kwargs);self._clock();return value

    @staticmethod
    def _stamp(st):
        return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_nlink,
                st.st_size,st.st_mtime_ns,st.st_ctime_ns)

    def _metadata(self, value):
        import json
        self.metadata+=len(json.dumps(value,ensure_ascii=True).encode())
        if self.metadata>self.MAX_METADATA:raise Rejected('Namespace metadata bound')

    def _names(self, fd):
        names=[]
        # scandir is bounded before materializing a directory's full inventory.
        self._clock();it=os.scandir(fd);primary=None
        try:
            for item in it:
                self._clock();self.entries+=1
                if self.entries>self.MAX_ENTRIES:raise Rejected('Namespace entry bound')
                names.append(item.name)
        except BaseException as error:primary=error;raise
        finally:
            try:it.close()
            except BaseException as error:
                if primary is None:raise
                primary.add_note('NAMESPACE_ITERATOR_CLOSE '+repr(error))
        self.metrics['enumerations']+=1;self._clock()
        return sorted(names)

    @staticmethod
    def _exact(names,name):
        key=unicodedata.normalize('NFC',name).casefold()
        if has_name_alias(names,name,key):
            raise Rejected('Case/Unicode namespace alias')

    def _room(self, pinned=()):
        # Remove ownership before close: an ambiguous close is never retried.
        # A failure aborts the acquisition; all remaining owners still close.
        while len(self.fds)>=self.MAX_DIRS:
            victim=next((p for p in self.fds if p not in pinned),None)
            if victim is None:raise Rejected('Namespace directory locator bound')
            fd=self.fds.pop(victim);self.metrics['close_attempts']+=1
            self.metrics['evictions']+=1
            os.close(fd);self._clock()

    def _directory(self,path):
        if path in self.fds:
            self.fds.move_to_end(path)
            return self.fds[path]
        if path not in self.path_parts:
            # Immutable spelling only. No stat, descriptor or authority result
            # survives a callback through this structural table.
            parts=(None if path==Path('/') else path.parent,path.name,
                   path==self.root or self.root in path.parents)
            self._metadata([str(path),None if parts[0] is None else str(parts[0]),parts[1],parts[2]])
            self.path_parts[path]=parts
        if len(path.parts)>128:raise Rejected('Namespace path depth bound')
        if self.MAX_DIRS<2:raise Rejected('Namespace directory locator bound')
        if path==Path('/'):
            self._room();self._clock();fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
            self.fds[path]=fd;self._clock()
        else:
            parent=self._directory(path.parent)
            names=self._names(parent);self._exact(names,path.name)
            self._room((path.parent,))
            self._clock();fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_DIRECTORY,dir_fd=parent)
            self.fds[path]=fd;self._clock()
        self.metrics['max_directory_fds']=max(self.metrics['max_directory_fds'],len(self.fds))
        st=self._call(os.fstat,fd)
        if path in self.edges:
            self.metrics['reopens']+=1
            before=self.edges[path]
            if (st.st_dev,st.st_ino,st.st_mode,st.st_uid)!=(before.st_dev,before.st_ino,before.st_mode,before.st_uid):
                raise Rejected('Namespace locator replaced on reopen')
        else:
            self.edges[path]=st;self._metadata([str(path),self._stamp(st)])
        if path!=Path('/'):
            named=self._call(os.stat,path.name,dir_fd=parent,follow_symlinks=False)
            if (named.st_dev,named.st_ino,stat.S_IFMT(named.st_mode))!=(st.st_dev,st.st_ino,stat.S_IFMT(st.st_mode)):
                raise Rejected('Namespace locator replaced')
        if path==self.root or self.root in path.parents:
            if unsafe(st):raise Rejected('Unsafe namespace directory')
            identity=self._call(persistent_fd,fd,path)
            if path in self.identities:
                if identity!=self.identities[path]:raise Rejected('Namespace persistent directory changed on reopen')
            else:self._metadata(identity);self.identities[path]=identity
        return fd

    def _edge(self,path):
        before=self.edges[path]
        parent_path,name,under_root=self.path_parts[path]
        # Reopen may evict any unrelated locator, but never its own parent
        # during acquisition. Reobtaining a child refreshes its original object.
        parent=None if parent_path is None else self._directory(parent_path)
        fd=self._directory(path)
        if parent is not None:
            # _directory pins its parent through child acquisition. These two
            # locators are still current; no callback or other open intervenes.
            named=self._call(os.stat,name,dir_fd=parent,follow_symlinks=False)
        else:named=self._call(os.fstat,fd)
        held=self._call(os.fstat,fd)
        for st in (named,held):
            if (st.st_dev,st.st_ino,st.st_mode,st.st_uid)!=(before.st_dev,before.st_ino,before.st_mode,before.st_uid):
                raise Rejected('Namespace locator replaced')
        if under_root:
            if unsafe(named) or unsafe(held):raise Rejected('Unsafe namespace directory')
        return fd,parent

    def _lineage(self,path):
        # After the original callback, validate every ancestor locator that
        # this read will actually use. Other observations remain provisional;
        # the final complete closure checks every edge, member and file again.
        ancestors=self.ancestor_paths.get(path)
        if ancestors is None:
            # Cache only immutable path spelling, never an identity/check/map.
            # Every edge below is freshly checked after every original poll.
            ancestors=(*reversed(path.parents),path)
            self._metadata([str(p) for p in ancestors]);self.ancestor_paths[path]=ancestors
        for ancestor in ancestors:self._edge(ancestor)

    def _edges(self, *, names=False):
        inventories={}
        for path in list(self.edges):
            fd,parent=self._edge(path)
            if names:
                if path in self.identities and self._call(persistent_fd,fd,path)!=self.identities[path]:raise Rejected('Namespace persistent directory changed')
                if parent is not None:
                    # Inventories are callback-free provisional name checks,
                    # keyed by path, never by a recyclable descriptor number.
                    if path.parent not in inventories:inventories[path.parent]=self._names(parent)
                    self._exact(inventories[path.parent],path.name)
        return inventories

    def _exists(self,path):
        parent=self._directory(path.parent)
        names=self._names(parent);self._exact(names,path.name)
        return path.name in names

    def _walk(self,path):
        fd=self._directory(path)
        names=self._names(fd);self.members[path]=names;self.member_stamps[path]=self._stamp(self._call(os.fstat,fd));self._metadata([str(path),names])
        for name in names:
            child=path/name
            if len(child.parts)>128:raise Rejected('Namespace path depth bound')
            fd=self._directory(path)
            st=self._call(os.stat,name,dir_fd=fd,follow_symlinks=False)
            self.paths.append(child)
            if stat.S_ISDIR(st.st_mode):self._walk(child)
            elif not stat.S_ISREG(st.st_mode):raise Rejected('Unexpected command evidence object')
            else:self.initial_files[child]=self._stamp(st);self._metadata([str(child),self.initial_files[child]])

    def _read(self,path):
        parent=self._directory(path.parent)
        self._clock();fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        primary=None;self.metrics['max_leaf_fds']=1
        try:
            before=self._call(os.fstat,fd)
            if not stat.S_ISREG(before.st_mode) or unsafe(before) or before.st_size>self.MAX_FILE:
                raise Rejected('Private ordinary bounded file required')
            identity=self._call(persistent_fd,fd,path)
            digest=hashlib.sha256();size=0
            retain=(self.capture_controls and self.limit is not None and path.parent==self.root/'control' and path.name.endswith('-intent.json'))
            chunks=[] if retain else None
            while True:
                raw=self._call(os.read,fd,min(65536,self.MAX_FILE+1-size))
                if not raw:break
                size+=len(raw)
                if size>self.MAX_FILE:raise Rejected('Namespace file size bound')
                digest.update(raw)
                if retain:chunks.append(raw)
            after=self._call(os.fstat,fd)
            named=self._call(os.stat,path.name,dir_fd=parent,follow_symlinks=False)
            if size!=after.st_size or self._stamp(before)!=self._stamp(after) or self._stamp(named)!=self._stamp(after) or self._call(persistent_fd,fd,path)!=identity:
                raise Rejected('Namespace file changed during read')
            if retain:
                value=b''.join(chunks);self.metadata+=len(value)
                if self.metadata>self.MAX_METADATA:raise Rejected('Namespace metadata/raw value bound')
                self.control_values[str(path.relative_to(self.root))]=value
            self.metrics['content_reads']+=1;self.metrics['content_bytes']+=size
            return (identity,digest.hexdigest(),self._stamp(after))
        except BaseException as error:primary=error;raise
        finally:
            self.metrics['close_attempts']+=1
            try:os.close(fd)
            except BaseException as error:
                if primary is None:raise
                primary.add_note('NAMESPACE_LEAF_CLOSE '+repr(error))
            try:self._clock()
            except BaseException as error:
                if primary is None:raise
                primary.add_note('NAMESPACE_LEAF_DEADLINE '+repr(error))

    def collect(self,poll):
        for path in self.paths:
            poll();self.check();self._lineage(path if path in self.members else path.parent)
            if path in self.members:continue
            if len(self.files)>=self.MAX_FILES:raise Rejected('Command evidence inventory bound')
            observation=self._read(path)
            if observation[2]!=self.initial_files[path]:raise Rejected('Command file changed across callback')
            self._metadata([str(path),observation]);self.files[path]=observation
        return self

    def extra(self,path):
        # Only check_ingress uses this for the already bound ingress reference.
        path=canonical(path);self._directory(path.parent)
        if path not in self.files:
            self.files[path]=self._read(path);self._metadata([str(path),self.files[path]])

    def finish(self,poll):
        import time
        primary=None;wall=time.monotonic();cpu=time.process_time()
        try:
            if self.boundary is None:poll()
            else:self.metrics['publication']=self.boundary(poll)
            self.check();self.limit=self.endpoint();self.entries=0;self._clock()
            closure=time.monotonic();self._edges(names=True)
            stamps={}
            for path,names in self.members.items():
                fd=self._directory(path);before=self._call(os.fstat,fd)
                if self._stamp(before)!=self.member_stamps[path]:raise Rejected('Command directory changed across callback')
                if self._names(fd)!=names:raise Rejected('Command namespace membership changed')
                after=self._call(os.fstat,fd)
                if self._stamp(before)!=self._stamp(after):raise Rejected('Command directory changed during closure')
                stamps[path]=self._stamp(after)
            for path in self.absent:
                if self._exists(path):raise Rejected('Absent command namespace appeared')
            for path,expected in self.files.items():
                if self._read(path)!=expected:raise Rejected('Command object/content changed after callback')
            self._edges(names=True)
            for path,stamp in stamps.items():
                if self._stamp(self._call(os.fstat,self._directory(path)))!=stamp:raise Rejected('Command directory changed after content closure')
            for path,expected in self.files.items():
                st=self._call(os.stat,path.name,dir_fd=self._directory(path.parent),follow_symlinks=False)
                if self._stamp(st)!=expected[2]:raise Rejected('Command file changed after content closure')
            for path in self.absent:
                if self._exists(path):raise Rejected('Absent command namespace appeared')
            result={str(path.relative_to(self.root)):observation[1] for path,observation in self.files.items() if self.root in path.parents and path.parts[len(self.root.parts)] in self.FOLDERS}
            self.metrics.update(closure_seconds=time.monotonic()-closure,finish_seconds=time.monotonic()-wall,finish_cpu_seconds=time.process_time()-cpu,remaining_seconds=self.limit-time.monotonic(),metadata_bytes=self.metadata)
        except BaseException as error:primary=error;raise
        finally:self.close(primary)
        return result

    def close(self,primary=None):
        if self.closed:return
        import time
        started=time.monotonic();self.closed=True;errors=[]
        try:_NAMESPACE_ACTIVE.reset(self.token)
        except BaseException as error:errors.append(error)
        for fd in reversed(list(self.fds.values())):
            self.metrics['close_attempts']+=1
            try:os.close(fd)
            except BaseException as error:errors.append(error)
        self.fds.clear()
        try:self._clock()
        except BaseException as error:errors.append(error)
        self.metrics.update(close_seconds=time.monotonic()-started,closed_mono=time.monotonic(),
                            remaining_after_close=None if self.limit is None else self.limit-time.monotonic())
        if primary is not None:
            for error in errors:primary.add_note('NAMESPACE_CLOSE '+repr(error))
        elif errors:
            for error in errors[1:]:errors[0].add_note('NAMESPACE_SECONDARY_CLOSE '+repr(error))
            raise errors[0]
