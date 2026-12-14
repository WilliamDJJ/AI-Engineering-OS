"""Direct-source entry. Trusted CPython/stdlib; no site or application cache imports."""
import sys
import os
from pathlib import Path
import stat
import json
import hashlib
import importlib.abc
import importlib.util


def startup_poll():
    import time
    proof=getattr(sys,'_aieb_native_prestart',None)
    if proof is not None and time.monotonic()>=proof['deadline']:
        raise RuntimeError('Native startup deadline expired')


def read_file(path):
    # Retain one opened object through read and identity checks. Never follow aliases.
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:
        raise RuntimeError('Uncanonical entry object')
    for parent in path.parents:
        if parent.is_symlink():raise RuntimeError('Entry ancestor alias')
    startup_poll()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_uid!=os.getuid():
            raise RuntimeError('Unsafe installed file')
        parts=[]
        while True:
            startup_poll()
            chunk=os.read(fd,1024*1024)
            startup_poll()
            if not chunk:break
            parts.append(chunk)
        after=os.fstat(fd);current=os.stat(path,follow_symlinks=False)
        def ident(s):return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
        if ident(before)!=ident(after) or ident(after)!=ident(current):raise RuntimeError('Entry object changed')
        return b''.join(parts)
    finally:os.close(fd)



def consume_native_prestart():
    import time
    value=os.environ.pop('AIEB_PRESTART_FD',None)
    if value is None or not value.isdecimal():raise RuntimeError('Use the reviewed native pre-start entry')
    fd=int(value)
    try:
        info=os.fstat(fd)
        if not stat.S_ISFIFO(info.st_mode):raise RuntimeError('Native pre-start pipe required')
        os.set_blocking(fd,False)
        raw=os.read(fd,256)
        if os.read(fd,1):raise RuntimeError('Oversized native proof')
    finally:os.close(fd)
    parts=raw.decode('ascii').splitlines()
    if len(parts)!=3 or len(parts[0])!=64:raise RuntimeError('Malformed native proof')
    started,deadline=map(float,parts[1:])
    if not (0<=started<=time.monotonic()<deadline<=started+35.000001):raise RuntimeError('Native entry deadline expired')
    descriptor=Path(os.environ.pop('AIEB_PRESTART_DESCRIPTOR',''))
    if hashlib.sha256(read_file(descriptor)).hexdigest()!=parts[0]:raise RuntimeError('Native descriptor binding changed')
    sys._aieb_native_prestart={'descriptor':str(descriptor),'sha256':parts[0],'started':started,'deadline':deadline}
    return sys._aieb_native_prestart

class VerifiedSources(importlib.abc.MetaPathFinder,importlib.abc.Loader):
    def __init__(self,root,sources):self.root=root;self.sources=sources
    def find_spec(self,fullname,path=None,target=None):
        if fullname!='bridge' and not fullname.startswith('bridge.'):return None
        rel=fullname.replace('.','/')[len('bridge/'): ] if fullname!='bridge' else ''
        package=(rel+'/' if rel else '')+'__init__.py'
        file=package if package in self.sources else rel+'.py'
        if file not in self.sources:raise ImportError('Unreviewed application module: '+fullname)
        spec=importlib.util.spec_from_file_location(fullname,self.root/file,loader=self,
             submodule_search_locations=[str((self.root/file).parent)] if file==package else None)
        return spec
    def get_filename(self,fullname):return self.find_spec(fullname).origin
    def get_resource_reader(self,fullname):
        from importlib.resources.readers import FileReader
        from types import SimpleNamespace
        return FileReader(SimpleNamespace(path=self.get_filename(fullname)))
    def create_module(self,spec):return None
    def get_code(self,fullname):
        spec=self.find_spec(fullname);return compile(self.sources[str(Path(spec.origin).relative_to(self.root))],spec.origin,'exec',dont_inherit=True)
    def get_source(self,fullname):return self.sources[str(Path(self.find_spec(fullname).origin).relative_to(self.root))].decode('utf-8')
    def exec_module(self,module):exec(self.get_code(module.__name__),module.__dict__)


def install_source_loader(*,desktop_local=False):
    if not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        raise RuntimeError('Use the installed console or exact -I -B -S direct bootstrap')
    root=Path(__file__).resolve(strict=True).parents[3]
    site=root.parent;venv=site.parents[2]
    if desktop_local:
        if sys.version_info[:3]!=(3,12,14):raise RuntimeError('Desktop requires validated Python 3.12.14')
        read_file(Path(sys.executable))
    else:
        if Path(sys.executable).parent!=venv/'bin' or Path(sys.executable).is_symlink():raise RuntimeError('Copied installed interpreter required')
        read_file(venv/'pyvenv.cfg')
        # Python 3.12 -S defers venv prefix setup to site.
        sys.prefix=sys.exec_prefix=str(venv)
    raw=read_file(root/'mac_local/package-files.json');mapping=json.loads(raw)
    if not isinstance(mapping,dict) or not mapping:raise RuntimeError('Missing package closure')
    actual=set();sources={}
    for p in root.rglob('*'):
        startup_poll()
        rel=p.relative_to(root)
        if '__pycache__' in rel.parts:continue  # ignored and preserved; never supplied to the loader
        if p.is_symlink():raise RuntimeError('Package alias')
        if not p.is_file() or str(rel)=='mac_local/package-files.json':continue
        actual.add(str(rel))
        data=read_file(p)
        if hashlib.sha256(data).hexdigest()!=mapping.get(str(rel)):raise RuntimeError('Package source/closure differs: '+str(rel))
        if p.suffix=='.py':sources[str(rel)]=data
    if actual!=set(mapping):raise RuntimeError('Missing or foreign application file')
    if any(n=='bridge' or n.startswith('bridge.') for n in sys.modules):raise RuntimeError('Application imported before verification')
    sys.meta_path.insert(0,VerifiedSources(root,sources))
    # Make importlib.resources and ordinary origin checks use the one verified site.
    sys.path.append(str(site))
    sys._aieb_verified_entry={'root':str(root),'entry':str(Path(__file__).resolve(strict=True)),
                              'manifest_sha256':hashlib.sha256(raw).hexdigest(),'mode':'desktop_local' if desktop_local else 'installed'}
    return sys._aieb_verified_entry


def main():
    desktop_local=len(sys.argv)>1 and sys.argv[1]=='--desktop-local'
    if desktop_local:
        del sys.argv[1]
        chat_local=len(sys.argv)>2 and sys.argv[1]=='chat' and sys.argv[2] in ('capabilities','summary','inspect','watch','return-accept')
        if not chat_local and (len(sys.argv)<2 or sys.argv[1] not in ('doctor','desktop','project-draft','project-preview','templates','version','--version','maintenance-local')):
            print('Desktop local entry has no native admission authority',file=sys.stderr);raise SystemExit(2)
    try:
        consume_native_prestart()
        install_source_loader(desktop_local=desktop_local)
        import time
        if time.monotonic()>=sys._aieb_native_prestart['deadline']:raise RuntimeError('Native startup deadline expired')
    except (RuntimeError,OSError,ValueError) as error:
        print('Installed entry rejected: '+str(error),file=sys.stderr);raise SystemExit(2)
    if len(sys.argv)>1 and sys.argv[1]=='runner':
        del sys.argv[1]
        from bridge.mac_local.runner import main as command
    elif len(sys.argv)>1 and sys.argv[1]=='run-script':
        import argparse,runpy
        p=argparse.ArgumentParser();p.add_argument('verb');p.add_argument('--path',type=Path,required=True);p.add_argument('--sha256',required=True)
        args,tail=p.parse_known_args()
        data=read_file(args.path)
        if hashlib.sha256(data).hexdigest()!=args.sha256:raise RuntimeError('Helper script binding differs')
        sys.argv=[str(args.path),*tail]
        from bridge.mac_local.health import budget
        with budget(seconds=35,category='INSTALLED_COMMAND'):
            exec(compile(data,str(args.path),'exec'),{'__name__':'__main__','__file__':str(args.path)})
        return
    else:
        from bridge.mac_local.__main__ import main as command
    if command.__module__=='bridge.mac_local.runner':
        command()  # Service lifetime retains its separately owned recurring budgets.
    else:
        from bridge.mac_local.health import budget
        with budget(seconds=35,category='INSTALLED_COMMAND'):
            command()

if __name__=='__main__':main()
