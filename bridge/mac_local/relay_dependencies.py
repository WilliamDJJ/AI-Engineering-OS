"""Load the pinned Apple silicon transport libraries on the first public proof or signing action."""
import hashlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
from threading import RLock
from .health import deadline_poll
from .local import Rejected

_LOCK_SHA256 = "e645cbf70588f50acc9d40b036beb757ed29d67186c5c96835401f65855fc2ea"
_installed = None
_lock = RLock()

def read_file(path):
    # Retain one opened object through read and identity checks. Never follow aliases.
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:
        raise RuntimeError('Uncanonical entry object')
    for parent in path.parents:
        if parent.is_symlink():raise RuntimeError('Entry ancestor alias')
    deadline_poll()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_uid!=os.getuid():
            raise RuntimeError('Unsafe installed file')
        # Each optional file belongs to one pinned wheel under this cap.
        maximum = 32 * 1024 * 1024
        if before.st_size > maximum:
            raise RuntimeError('Optional dependency exceeds the file limit')
        parts = []
        remaining = before.st_size
        while remaining:
            deadline_poll()
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            if not chunk:
                raise RuntimeError('Optional dependency shortened during read')
            parts.append(chunk)
            remaining -= len(chunk)
        deadline_poll()
        after=os.fstat(fd);current=os.stat(path,follow_symlinks=False)
        def ident(s):return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
        if ident(before)!=ident(after) or ident(after)!=ident(current):raise RuntimeError('Entry object changed')
        return b''.join(parts)
    finally:os.close(fd)



class VerifiedDependencies(importlib.abc.MetaPathFinder,importlib.abc.Loader):
    """Fixed optional wheel closure; Python executes captured bytes, never caches.

    Native dlopen uses the same verified, still-open object through /dev/fd.
    The reviewed arm64 wheels link only Apple system libraries (OpenSSL static).
    Unknown platforms/dependencies stay unavailable rather than adopting PATH.
    """
    names=('cryptography','cffi','pycparser','_cffi_backend')
    def __init__(self,site,lock):
        self.site=site;self.lock=lock;self.sources={};self.natives={};self.present=False
        import platform
        present=[(site/n).exists() for n in ('cryptography','cffi','pycparser')]
        if not any(present):return
        if not all(present) or sys.platform!=lock['platform'] or platform.machine()!=lock['machine'] or sys.version_info[:2]!=(3,12):
            raise RuntimeError('Optional relay dependency closure unavailable/unsupported')
        expected=set(lock['files']);roots={Path(n).parts[0] for n in expected};actual=set()
        for name in roots:
            root=site/name
            paths=[root] if root.is_file() else root.rglob('*')
            for p in paths:
                rel=p.relative_to(site)
                if '__pycache__' in rel.parts:continue
                if p.is_symlink():raise RuntimeError('Dependency alias')
                if p.is_file():actual.add(str(rel))
        ignored={n for n in actual if '.dist-info/' in n and Path(n).name in ('RECORD','INSTALLER','REQUESTED','direct_url.json')}
        if actual-ignored!=expected:raise RuntimeError('Missing/foreign dependency file')
        for name,h in lock['files'].items():
            raw=read_file(site/name)
            if hashlib.sha256(raw).hexdigest()!=h:raise RuntimeError('Optional dependency closure differs: '+name)
            if name.endswith('.py'):self.sources[name]=raw
            if name.endswith('.so'):self.natives[name]=h
        if any(n==prefix or n.startswith(prefix+'.') for n in sys.modules for prefix in self.names):raise RuntimeError('Dependency imported before verification')
        self.present=True
    def find_spec(self,fullname,path=None,target=None):
        if not any(fullname==n or fullname.startswith(n+'.') for n in self.names):return None
        if not self.present:raise ImportError('Reviewed optional relay dependencies not installed')
        rel=fullname.replace('.','/');pkg=rel+'/__init__.py';file=pkg if pkg in self.sources else rel+'.py'
        if file in self.sources:
            return importlib.util.spec_from_file_location(fullname,self.site/file,loader=self,submodule_search_locations=[str((self.site/file).parent)] if file==pkg else None)
        native=[n for n in self.natives if n.startswith(rel+'.') and '/' not in n[len(rel):]]
        if len(native)!=1:raise ImportError('Unreviewed dependency module: '+fullname)
        return importlib.util.spec_from_file_location(fullname,self.site/native[0],loader=VerifiedNative(self.site/native[0],self.natives[native[0]]))
    def create_module(self,spec):return None
    def exec_module(self,module):
        file=str(Path(module.__spec__.origin).relative_to(self.site))
        exec(compile(self.sources[file],module.__spec__.origin,'exec',dont_inherit=True),module.__dict__)


class VerifiedNative(importlib.abc.Loader):
    def __init__(self,path,expected):self.path=path;self.expected=expected;self.loader=None
    def create_module(self,spec):
        import importlib.machinery
        fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or st.st_size > 32 * 1024 * 1024:
                raise ImportError('Unsafe native dependency')
            digest = hashlib.sha256()
            remaining = st.st_size
            while remaining:
                deadline_poll()
                chunk = os.read(fd, min(remaining, 1024 * 1024))
                if not chunk:
                    raise ImportError('Native dependency shortened during import')
                digest.update(chunk)
                remaining -= len(chunk)
            current = os.stat(self.path, follow_symlinks=False)
            def identity(value):
                return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns
            if identity(st) != identity(os.fstat(fd)) or identity(st) != identity(current) or digest.hexdigest() != self.expected:
                raise ImportError('Native dependency changed before import')
            deadline_poll()
            self.loader=importlib.machinery.ExtensionFileLoader(spec.name,'/dev/fd/'+str(fd))
            pinned=importlib.util.spec_from_file_location(spec.name,'/dev/fd/'+str(fd),loader=self.loader)
            return self.loader.create_module(pinned)
        finally:os.close(fd)
    def exec_module(self,module):self.loader.exec_module(module)



def require_dependencies():
    global _installed
    with _lock:
        if _installed is not None and _installed in sys.meta_path:
            return
        from .package_identity import verify
        verify(installed=True)
        core = Path(__file__).resolve().parent
        raw = read_file(core/'data/relay/dependencies-macos-arm64.json')
        if hashlib.sha256(raw).hexdigest() != _LOCK_SHA256:
            raise Rejected('Optional relay lock changed')
        finder = VerifiedDependencies(core.parent.parent, json.loads(raw))
        if not finder.present:
            raise Rejected('RELAY_CRYPTO_UNAVAILABLE: install the pinned optional Mac distributions')
        sys.meta_path.insert(0, finder)
        _installed = finder
