"""Exact installed module entry and copied-interpreter environment identity."""
from pathlib import Path
import hashlib
import json
import os
import sys
import sysconfig
from .local import Rejected
from .protocol.rendering import canonical_json_bytes,content_sha256
from .domain import checked_path,OwnedTree
from . import package_identity


def launch_argv(record, arguments):
    """Construction only; callers still authenticate and verify the target.

    A historical installation may be inspected, never executed through a
    direct-interpreter fallback by a current recovery caller.
    """
    if record.get('schema')!=2 or not isinstance(record.get('native_prestart'),dict):
        raise Rejected('Legacy installation requires explicit reviewed native staging')
    native=record['native_prestart'];root=Path(record['venv']).parent/'entry'
    if native.get('launcher')!=str(root/'ai-engineering-os') or native.get('descriptor')!=str(root/'runtime.prestart'):
        raise Rejected('Native installation launch association differs')
    if not isinstance(arguments,list) or not arguments or any(type(x) is not str or '\x00' in x for x in arguments):
        raise Rejected('Exact installed command arguments required')
    return [native['launcher'],*arguments]


def launched_process_argv(record, arguments):
    launch_argv(record,arguments)
    return [record['interpreter'],'-I','-B','-S',
            str(Path(record['package_root'])/'mac_local/data/entry/bootstrap.py'),*arguments]


def child_environment(deadline):
    """Use the current caller scope, never the parent's consumed startup pipe."""
    import math,time
    from .health import CURRENT
    active=CURRENT.get()
    if active is None:raise Rejected('Inherited recovery budget required')
    active.poll()
    if type(deadline) not in (int,float) or not math.isfinite(deadline) or not time.monotonic()<deadline<=active.deadline:
        raise Rejected('Invalid inherited child deadline')
    env=dict(os.environ)
    for name in ('AIEB_PRESTART_FD','AIEB_PRESTART_DESCRIPTOR','PYTHONPYCACHEPREFIX'):env.pop(name,None)
    env.update(AIEB_PARENT_DEADLINE=repr(deadline),PYTHONDONTWRITEBYTECODE='1')
    return env


def native_diagnostics(raw, *, success, required=True):
    """Bounded typed stderr; telemetry is never permission or effect evidence."""
    import math
    from .local import strict_json
    if not isinstance(raw,bytes) or len(raw)>16384:raise Rejected('Native diagnostic bound')
    lines=raw.splitlines();marker=None;failure=None
    if lines:
        try:value=strict_json(lines[0])
        except (Rejected,ValueError,UnicodeError) as error:raise Rejected('Unrecognized native diagnostic') from error
        if isinstance(value,dict) and value.get('prestart')=='EXEC_ATTEMPT':
            if set(value)!={'prestart','elapsed','remaining'} or not all(type(value[k]) in (int,float) and math.isfinite(value[k]) for k in ('elapsed','remaining')) or not (0<=value['elapsed']<35 and 0<value['remaining']<=35 and value['elapsed']+value['remaining']<=35.001):
                raise Rejected('Invalid native launch diagnostic')
            marker=value;lines=lines[1:]
    if required and success and marker is None:raise Rejected('Missing native launch diagnostic')
    if success and lines:raise Rejected('Unexplained native success diagnostic')
    if not success and lines:
        if len(lines)!=1:raise Rejected('Unexplained native failure diagnostics')
        failure=strict_json(lines[0])
        if not isinstance(failure,dict) or failure.get('result') not in ('REJECTED','REVIEWED_CHILD_HELD','TRANSITION_HELD'):
            raise Rejected('Unrecognized native failure diagnostic')
        if set(failure)-{'result','classification','reason','error_type','application_control_success','publication','secondary_failures','preparation_failure','preparation_diagnostic','effects'}:
            raise Rejected('Unknown native diagnostic fields')
        if 'effects' in failure and failure['effects']!='NONE':raise Rejected('Invalid native effect diagnostic')
        if type(failure.get('reason')) is not str or len(failure['reason'])>256:raise Rejected('Invalid native failure reason')
    return {'prestart':marker,'failure':failure}


def process_argv(config, path=None):
    service=config['service'];path=str(path or config['config_path'])
    if config.get('schema_version')==4:
        if service['program']!='bridge.mac_local.runner':raise Rejected('Installed runner module required')
        from .isolated_runner import arguments
        return [service['interpreter'],'-I','-B','-S',str(Path(config['installation']['package_root'])/'mac_local/data/entry/bootstrap.py'),'runner','--config',path,*arguments(config)]
    return [service['interpreter'],service['program'],'--config',path]


def argv(config,path=None):
    native=config.get('installation',{}).get('native_prestart')
    if native:
        from .isolated_runner import arguments
        return [native['launcher'],'runner','--config',str(path or config['config_path']),*arguments(config)]
    return process_argv(config,path)

def native_record(*, acquisition=None, role="native-record"):
    from . import verification_acquisition as A
    proof=getattr(sys,'_aieb_native_prestart',None)
    if not isinstance(proof,dict):raise Rejected('Native pre-start proof required')
    descriptor=checked_path(Path(proof['descriptor']))
    if (content_sha256(descriptor.read_bytes()) if acquisition is None else A.read(acquisition,descriptor,role))!=proof['sha256']:raise Rejected('Native descriptor changed')
    launcher=descriptor.parent/'ai-engineering-os'
    from .fs_identity import persistent
    return {'descriptor':str(descriptor),'descriptor_sha256':proof['sha256'],
            'launcher':str(checked_path(launcher)),'launcher_sha256':content_sha256(launcher.read_bytes()) if acquisition is None else A.read(acquisition,launcher,role),
            'objects':{str(p):persistent(p) for p in (descriptor,launcher)}}


def entry_path():
    return Path(__file__).parent/'data/entry/bootstrap.py'


def require_entry():
    value=getattr(sys,'_aieb_verified_entry',{})
    if not isinstance(getattr(sys,'_aieb_native_prestart',None),dict) or value.get('entry')!=str(entry_path()) or value.get('mode','installed')!='installed' or not sys.flags.no_site:
        raise Rejected('Use the verified direct-source installed entry')


def stdlib_identity(root, *, acquisition=None, role="stdlib"):
    from . import verification_acquisition as A
    from .health import deadline_poll,hash_file
    deadline_poll()
    root=checked_path(Path(root));values={}
    walk=os.walk(root) if acquisition is None else A.bounded_walk(root,excluded=('site-packages','__pycache__'))
    for directory,subdirs,names in walk:
        deadline_poll()
        subdirs[:]=sorted(x for x in subdirs if x not in ('site-packages','__pycache__'))
        # Share only lexical spelling inside this walked directory. All fresh
        # observations, original polls and full-byte reads remain per member.
        directory_path=Path(directory)
        relative_directory=directory_path.relative_to(root)
        relative_prefix='' if relative_directory==Path('.') else str(relative_directory)+'/'
        for name in sorted(names):
            deadline_poll()
            p=directory_path/name
            if p.suffix not in ('.py','.so','.dylib'):continue
            if p.is_symlink():raise Rejected('Unexpected standard library alias')
            values[relative_prefix+name]=hash_file(p) if acquisition is None else A.read(acquisition,p,role)
    deadline_poll()
    if not values:raise Rejected('Base standard library unavailable')
    return content_sha256(canonical_json_bytes(values))


def record(*,wheel_sha256,release_manifest):
    """Run only inside the final copied environment; records no domain effects."""
    if sys.prefix==sys.base_prefix or Path(sys.executable).is_symlink():
        raise Rejected('Copied venv interpreter required')
    require_entry()
    root=checked_path(Path(sys.prefix));package=package_identity.verify(installed=True)
    python=checked_path(Path(sys.executable));base=checked_path(Path(sys._base_executable).resolve())
    files={str(p):content_sha256(p.read_bytes()) for p in (python,root/'pyvenv.cfg',base)}
    wrappers={}
    for name in ('ai-engineering-os',):
        p=checked_path(root/'bin'/name);raw=p.read_bytes()
        if raw!=(entry_path().parent/name).read_bytes():raise Rejected('Console source association differs')
        wrappers[str(p)]=content_sha256(raw)
    site=Path(package['package_root']).parent
    hooks={str(p):content_sha256(p.read_bytes()) for p in site.glob('*.pth')}
    if any(p.exists() for p in (site/'sitecustomize.py',site/'usercustomize.py')):
        raise Rejected('Customization hooks are not supported')
    # Only the known setuptools hook may exist; its exact bytes enter review.
    if any(Path(p).name!='distutils-precedence.pth' for p in hooks):
        raise Rejected('Unapproved site hook or editable install')
    manifest_path=checked_path(Path(release_manifest))
    stdlib=checked_path(Path(sysconfig.get_path('stdlib')).resolve())
    from .fs_identity import persistent
    objects={str(p):persistent(p) for p in (root,python,Path(package['package_root']),Path(package['package_root'])/'mac_local/package-files.json',root/'pyvenv.cfg',*[Path(p) for p in wrappers])}
    return {'schema':2,'native_prestart':native_record(),'venv':str(root),'interpreter':str(python),'python_version':sys.version.split()[0],
            'base_prefix':sys.base_prefix,'stdlib':{'path':str(stdlib),'sha256':stdlib_identity(stdlib)},'files':files,'wrappers':wrappers,'hooks':hooks,
            'objects':objects,'package_root':package['package_root'],'source_sha256':package['source_sha256'],
            'package_manifest_sha256':package['manifest_sha256'],'wheel_sha256':wheel_sha256,
            'release_manifest':{'path':str(manifest_path),'sha256':content_sha256(manifest_path.read_bytes())}}


def verify(config, *, consumer_binding=None, acquisition=None, role="current"):
    if consumer_binding is not None:
        from .predecessor_read import Binding
        if type(consumer_binding) is not Binding:raise Rejected('Typed predecessor read binding required')
        if acquisition is not None:raise Rejected('Authentication is an acquisition barrier')
        consumer_binding.verify(config)
        return config['installation']
    require_entry()
    return _verify(config, executing=True, acquisition=acquisition, role=role)


def verify_target(config, *, acquisition=None, role="target"):
    """Only artifact integrity. This result is not an executing permit."""
    return _verify(config, executing=False, acquisition=acquisition, role=role)


def _verify(config, *, executing, acquisition=None, role="current"):
    from . import verification_acquisition as A
    from .health import deadline_poll,hash_file
    deadline_poll()
    value=config['installation']
    if value['schema'] not in (1,2) or value['python_version']!='3.12.14':raise Rejected('Unvalidated Python runtime')
    if value['interpreter']!=config['service']['interpreter'] or value['source_sha256']!=config['source_sha256']:
        raise Rejected('Installation/config/source binding differs')
    if value['schema']==2:
        native=value['native_prestart']
        from .fs_identity import persistent
        if set(native)!= {'descriptor','descriptor_sha256','launcher','launcher_sha256','objects'}:raise Rejected('Native binding fields differ')
        if set(native['objects'])!={native['descriptor'],native['launcher']}:raise Rejected('Native object membership differs')
        for name,identity in native['objects'].items():
            if persistent(Path(name))!=identity:raise Rejected('Native entry object replaced')
        for key in ('descriptor','launcher'):
            p=checked_path(Path(native[key]))
            if p.stat().st_nlink!=1 or p.stat().st_uid!=os.getuid() or (hash_file(p) if acquisition is None else A.read(acquisition,p,role+'-native'))!=native[key+'_sha256']:
                raise Rejected('Native pre-start binding changed')
        if executing and native_record(acquisition=acquisition,role=role+"-executing-native")!=native:raise Rejected('Executing native entry differs')
    elif executing:raise Rejected('Legacy installation requires explicit reviewed native staging')
    if executing and (Path(sys.prefix)!=Path(value['venv']) or Path(sys.executable)!=Path(value['interpreter'])):
        raise Rejected('Command must execute in the exact reviewed installation')
    if (executing and sys.base_prefix!=value['base_prefix']) or stdlib_identity(value['stdlib']['path'],acquisition=acquisition,role=role+'-stdlib')!=value['stdlib']['sha256']:
        raise Rejected('Base runtime dependency changed')
    for name,h in {**value['files'],**value['wrappers'],**value['hooks']}.items():
        p=checked_path(Path(name))
        if p.stat().st_nlink!=1 or p.stat().st_uid!=os.getuid() or (hash_file(p) if acquisition is None else A.read(acquisition,p,role+'-environment'))!=h:
            raise Rejected('Installed environment changed')
    from .fs_identity import persistent
    for p,expected in value['objects'].items():
        if persistent(Path(p))!=expected:raise Rejected('Installed object replaced')
    site=Path(value['package_root']).parent
    if {str(p) for p in site.glob('*.pth')}!=set(value['hooks']) or any((site/n).exists() for n in ('sitecustomize.py','usercustomize.py')):
        raise Rejected('Installed import hooks changed')
    observed=(package_identity.verify(config['source_sha256'],installed=True,acquisition=acquisition,role=role+'-package') if executing else
              package_identity.verify_artifact(value['package_root'],config['source_sha256'],installed=True,acquisition=acquisition,role=role+'-package'))
    if observed['package_root']!=value['package_root'] or observed['manifest_sha256']!=value['package_manifest_sha256']:
        raise Rejected('Installed import origin/manifest differs')
    ref=value['release_manifest'];p=checked_path(Path(ref['path']))
    if (hash_file(p) if acquisition is None else A.read(acquisition,p,role+'-release'))!=ref['sha256']:raise Rejected('Release manifest changed')
    deadline_poll()
    return value


def isolated_entry(config, args):
    """Application code cannot repair an already imported untrusted cache."""
    require_entry()
    verify(config)


def stdlib_requests(root, *, role='stdlib'):
    from . import verification_acquisition as A
    from .health import deadline_poll
    root=checked_path(Path(root));requests=[];directories=0
    for directory,subdirs,names in A.bounded_walk(root,excluded=('site-packages','__pycache__')):
        deadline_poll();directories+=1
        if directories>A.Acquisition.MAX_DIRECTORIES:raise Rejected('Standard library directory bound')
        subdirs[:]=sorted(x for x in subdirs if x not in ('site-packages','__pycache__'))
        for name in sorted(names):
            deadline_poll();p=Path(directory)/name
            if p.suffix not in ('.py','.so','.dylib'):continue
            if len(requests)>=A.Acquisition.MAX_MEMBERS:raise Rejected('Standard library member bound')
            requests.append(A.request(p,role))
    return requests


def acquisition_requests(config, *, executing, role):
    from . import verification_acquisition as A
    v=config['installation'];requests=[]
    if v['schema']==2:
        n=v['native_prestart']
        requests.extend(A.request(n[k],role+'-native') for k in ('descriptor','launcher'))
        if executing:requests.extend(A.request(n[k],role+'-executing-native') for k in ('descriptor','launcher'))
    requests.extend(stdlib_requests(v['stdlib']['path'],role=role+'-stdlib'))
    requests.extend(A.request(p,role+'-environment') for p in {**v['files'],**v['wrappers'],**v['hooks']})
    requests.extend(package_identity.acquisition_requests(v['package_root'],role=role+'-package'))
    requests.append(A.request(v['release_manifest']['path'],role+'-release'))
    return requests
