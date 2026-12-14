"""Finite installed TEST_ONLY Runner input; never a general adapter loader."""
from dataclasses import dataclass
from pathlib import Path
import copy, hashlib, json, math, os, stat, sys, time
from . import fs_identity as F
from .local import Rejected, fields, strict_json, canonical_uuid
from .protocol.rendering import canonical_json_bytes as encode
from .health import CURRENT, deadline_poll, deadline_scope, tighten_deadline

KIND='AIEB_ISOLATED_RUNNER_V2'
MAX_INPUT=262144
MAX_RECORD=1048576
MAX_COMMENTS=256
MAX_CALLS=128

def require(value,message):
    if not value:raise Rejected(message)

def digest(value):return hashlib.sha256(encode(value)).hexdigest()

def core(config):
    value=copy.deepcopy(config)
    value.pop('review',None);value.pop('isolated_runner',None)
    return digest(value)

def reference(config):
    if 'isolated_runner' not in config:return None
    value=config['isolated_runner']
    fields(value,{'path','sha256'})
    require(config.get('schema_version')==4,'Isolated Runner requires installed config')
    p=Path(value['path'])
    require(p.is_absolute() and '..' not in p.parts and p==F.canonical(p),'Isolated input path')
    require(type(value['sha256']) is str and len(value['sha256'])==64 and not set(value['sha256'])-set('0123456789abcdef'),'Isolated input digest')
    return value

def arguments(config):
    ref=reference(config)
    return [] if ref is None else ['--isolated-input',ref['path'],'--isolated-sha256',ref['sha256']]

def read_file(path, *, expected=None, identity=None, limit=MAX_RECORD):
    """One retained no-follow object; F.opened preserves read/close ordering."""
    p=F.canonical(Path(path));deadline_poll()
    with F.opened(p,exact_names=True) as fd:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0<=before.st_size<=limit,'Isolated input file bound')
        observed=F.persistent_fd(fd,p)
        if identity is not None:require(observed==identity,'Isolated input object changed')
        parts=[];total=0
        while total<=limit:
            deadline_poll();part=os.read(fd,min(65536,limit+1-total))
            if not part:break
            parts.append(part);total+=len(part)
        data=b''.join(parts);after=os.fstat(fd)
        stamp=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid,s.st_nlink)
        require(total==before.st_size and total<=limit and stamp(before)==stamp(after),'Isolated input changed during read')
        if expected is not None:require(hashlib.sha256(data).hexdigest()==expected,'Isolated input content changed')
    deadline_poll();return data,observed

def directory(ref, *, under=None):
    fields(ref,{'path','object'});p=F.canonical(Path(ref['path']))
    if under is not None:require(p.is_relative_to(under),'Isolated directory escaped fixture')
    with F.opened(p,exact_names=True) as fd:
        require(stat.S_ISDIR(os.fstat(fd).st_mode),'Isolated directory required')
        require(F.persistent_fd(fd,p)==ref['object'],'Isolated directory replaced')
    return p

def file_reference(ref, *, under=None):
    fields(ref,{'path','sha256','object'});p=F.canonical(Path(ref['path']))
    if under is not None:require(p.is_relative_to(under),'Isolated file escaped fixture')
    return read_file(p,expected=ref['sha256'],identity=ref['object'])[0]

def input_shape(value):
    fields(value,{'schema','kind','config','fixture','root','genesis','deployment','evidence','control','source_sha256','native','transport','timing','supervision'})
    from .metadata_gate import shape
    shape(value['supervision'])
    require(type(value['schema']) is int and value['schema']==2 and value['kind']==KIND,'Isolated input schema')
    fields(value['config'],{'path','core_sha256'});fields(value['native'],{'descriptor','launcher'})
    fields(value['transport'],{'kind','root','max_calls'})
    require(value['transport']['kind']=='FINITE_FAKE_READS_V1' and type(value['transport']['max_calls']) is int and 1<=value['transport']['max_calls']<=MAX_CALLS,'Isolated transport contract')
    fields(value['timing'],{'started','local_end','outer_end'});t=value['timing']
    require(all(type(x) in (int,float) and math.isfinite(x) for x in t.values()),'Isolated finite timing')
    require(t['started']<=time.monotonic()<t['local_end']<=t['started']+15 and t['local_end']<=t['outer_end']<=t['started']+35,'Isolated original timing interval')

def validate_boundary(config,deployment):
    """Read-only evolution gate, before any test-domain transaction or owner write."""
    ref=reference(config)
    require(ref is not None,'Isolated input reference required')
    raw,_=read_file(ref['path'],expected=ref['sha256'],limit=MAX_INPUT)
    value=strict_json(raw)
    input_shape(value)
    fixture=directory(value['fixture'])
    root=directory(value['root'],under=fixture)
    require(root==fixture/'domain' and config['root']==str(root),'Isolated evolution root')
    require(deployment.path('system')==fixture==deployment.path('scratch') and deployment.path('state')==root,'Isolated evolution layout')
    require(Path(config['config_path']).is_relative_to(fixture/'configs') and Path(ref['path']).is_relative_to(fixture/'configs'),'Isolated evolution input confinement')
    require(value['kind']==KIND and value['schema']==2 and value['config']=={'path':config['config_path'],'core_sha256':core(config)},'Isolated evolution config binding')
    require(value['genesis']['path']==str(root/'domain.json'),'Isolated evolution genesis path')
    genesis=strict_json(file_reference(value['genesis'],under=fixture))
    require(genesis.get('mode')=='TEST_ONLY' and genesis.get('domain_id')==config['domain_id'] and genesis.get('generation')==config['generation'],'Production evolution cannot use isolated input')
    require(file_reference(value['deployment'],under=fixture)==deployment.encoded,'Isolated deployment changed')
    for name in ('evidence','control'):directory(value[name],under=fixture)
    require(directory(value['transport']['root'],under=fixture)==fixture/'private-service','Isolated transport path')
    require(value['source_sha256']==config['source_sha256'],'Isolated evolution source')
    native=config['installation']['native_prestart']
    for key in ('descriptor','launcher'):
        r=value['native'][key]
        require(r=={'path':native[key],'sha256':native[key+'_sha256'],'object':native['objects'][native[key]]},'Isolated native binding mismatch')
        file_reference(r)
    return value

class Evidence:
    production=False
    def __init__(self,context):
        self.context=context;self.deployment=context.deployment;self.seen=set()
    def comment(self,ref):
        canonical_uuid(ref['comment_id']);canonical_uuid(ref['issue_id'])
        self.seen.add(ref['comment_id']);require(len(self.seen)<=MAX_COMMENTS,'Isolated evidence count')
        root=directory(self.context.value['evidence'],under=self.context.fixture)
        data,_=read_file(root/(ref['comment_id']+'.json'))
        row=strict_json(data)
        require(type(row) is dict and row.get('id')==ref['comment_id'] and row.get('issue_id')==ref['issue_id'],'Isolated evidence identity')
        require(type(row.get('content')) is str and hashlib.sha256(row['content'].encode()).hexdigest()==ref['sha256'],'Isolated evidence content')
        return row

class ReadTransport:
    """Fixed read-only synthetic CLI; no live executable or write operation."""
    production=False
    def __init__(self,domain,root,context):
        from .testing import FakeCLI
        require(domain.mode=='TEST_ONLY' and domain.admission.test,'Isolated transport requires admitted test domain')
        require(Path(root)==Path(context.config['service']['cwd']),'Isolated transport cwd changed')
        expected=directory(context.value['transport']['root'],under=context.fixture)
        require(expected==Path(root),'Isolated transport root changed')
        # This mode never initializes or replaces a remote store.
        read_file(expected/'remote.json')
        self.fake=FakeCLI(domain,expected);self.calls=[];self.limit=context.value['transport']['max_calls']
    def call(self,args):
        require(type(args) is list and all(type(x) is str for x in args),'Isolated transport argv')
        allowed=(args[:2] in (['squad','get'],['agent','get'],['project','get'],['issue','get'],['issue','runs'],['issue','list']) or args[:3] in (['squad','member','list'],['project','resource','list'],['issue','comment','list']))
        require(type(args) is list and all(type(x) is str for x in args) and allowed,'Isolated transport refuses mutation/unknown command')
        require(len(self.calls)<self.limit,'Isolated transport call bound');self.calls.append(list(args))
        return self.fake.call(args)

@dataclass
class Context:
    config:dict
    config_path:Path
    input_path:Path
    input_sha256:str
    value:dict
    fixture:Path
    layout:object
    deployment:object
    local_end:float
    outer_end:float
    reader:object=None

    def assert_config(self,config,layout):
        require(config==self.config and layout==self.layout and layout.test,'Isolated admitted config/layout mismatch')
        require(reference(config)=={'path':str(self.input_path),'sha256':self.input_sha256},'Isolated config input reference changed')
        require(core(config)==self.value['config']['core_sha256'],'Isolated config core changed')

    def before_open(self,permit):
        self.assert_config(permit.config,permit.layout)
        require(permit.test and permit.reader is self.reader and permit.deployment==self.deployment,'Production/isolated dependency mixing')
        for name in ('root','evidence','control'):
            directory(self.value[name],under=self.fixture)
        genesis=strict_json(file_reference(self.value['genesis'],under=self.fixture))
        require(genesis.get('mode')=='TEST_ONLY' and genesis.get('domain_id')==permit.config['domain_id'] and genesis.get('generation')==permit.config['generation'],'Nonisolated or foreign genesis')
        read_file(self.input_path,expected=self.input_sha256,limit=MAX_INPUT)
        deadline_poll()

    def transport(self,domain,root):return ReadTransport(domain,root,self)

    def compare(self,runner,request):
        """One finite read-only NRL01 operation on this actual writer/session."""
        from . import maintenance_admission as M, maintenance_recovery as R
        fields(request,{'schema','kind','target','input_sha256','config_sha256','local_end','annex','proof'})
        require(request['schema']==1 and request['kind']=='NRL01_COMPARE' and
                request['target']==runner.control_target() and request['input_sha256']==self.input_sha256 and
                request['config_sha256']==digest(self.config) and request['local_end']==self.local_end,
                'Isolated comparison target/config/end changed')
        annex=strict_json(file_reference(request['annex'],under=self.fixture))
        proof=strict_json(file_reference(request['proof'],under=self.fixture))
        require(annex['root']==self.config['root'] and annex['domain_id']==self.config['domain_id'], 'Isolated comparison root')
        domain=runner.domain;domain.require_writer();active=CURRENT.get()
        require(active is not None and active.session is runner.health,'Actual Runner session required')
        manager=M.Journal(self.config,self.deployment)
        with manager.locked():
            require(R._namespace_contract(domain.tree) is not None,'Actual held namespace callback required')
            original,old_order=ordered_inventory(domain.tree,R._command_inventory_original)
            current,new_order=ordered_inventory(domain.tree,R.command_inventory)
            require(old_order==new_order,'Complete NRL01 poll positions differ')
            require(original==current and len(current)==236,'Complete NRL01 ordinary inventory differs')
            first=R.check_ingress(annex,inventory=R._command_inventory_original)
            second=R.check_ingress(annex,inventory=R.command_inventory)
            require(first==second,'Both ingress traversals differ')
            record=R.Journal(manager).evidence()
            from .platform_service import boot_identity
            R.verify_ordinary_lineage(domain.tree,record,proof,self.config,domain=domain,
                observation={'boot':boot_identity(),'target':runner.control_target()},inventory=current)
            require(F._NAMESPACE_ACTIVE.get() is None,'Namespace descriptors remain active')
            # A fresh final pass is required after the complete lineage validation.
            require(R.command_inventory(domain.tree)==current and F._NAMESPACE_ACTIVE.get() is None,'Final closure changed')
        return {'schema':1,'kind':'NRL01_ISOLATED_COMPARISON','target':runner.control_target(),
                'baseline':original,'current':current,'original_poll_positions':old_order,'current_poll_positions':new_order,'ingress_baseline':first,'ingress_current':second,
                'local_end':self.local_end,'authority':False,'genuine_R06':False}

    def run(self,runner):
        """Actual Runner callbacks; data only requests an ordinary owned stop."""
        from .domain import OwnedTree
        from .lifecycle import process_identity
        from .installation import process_argv
        require(process_identity(os.getpid()).endswith(' '.join(process_argv(self.config,self.config_path))),'Isolated Runner real argv mismatch')
        control=OwnedTree(directory(self.value['control'],under=self.fixture))
        active=CURRENT.get();require(active is not None,'Isolated Runner original budget required')
        prior_session=active.session;active.session=runner.health
        try:
            # Publish the real uninitialized Runner status, then wait for the
            # controller's actual append-only incomplete-start observation.
            # This deterministic fixture ordering does not manufacture a PID,
            # process string, readiness result or controller record.
            runner.health.pulse()
            from .lifecycle import last_control
            from types import SimpleNamespace
            intent,_=last_control(SimpleNamespace(tree=runner.domain.tree))
            require(intent is not None and intent['operation']=='bootstrap' and
                    intent['config_sha256']==digest(self.config),'Isolated initial control intent')
            require(intent['sequence'] in (59,61),'Finite NRL01 start sequence')
            if intent['sequence']==59:
                pin='control/'+str(intent['sequence']).zfill(8)+'-completion-required.json'
                while not runner.domain.tree.path(pin).exists():
                    deadline_poll();time.sleep(min(.01,max(0,self.local_end-time.monotonic())))
                pending=strict_json(runner.domain.tree.read(pin))
                require(pending.get('identity_pending') is True and pending.get('runner') is None and
                        pending['status']['pid']==os.getpid() and pending['process']==process_identity(os.getpid()),
                        'Isolated parent completion pin differs')
            iterations=0
            while not runner.stopping:
                iterations+=1;require(iterations<=512,'Isolated Runner finite tick cap')
                deadline_poll()
                runner.serve(interval=.05,samples=1)
                target=runner.control_target()
                observation={'schema':1,'kind':'ISOLATED_RUNNER','target':target,'input_sha256':self.input_sha256,'config_sha256':digest(self.config),'local_end':self.local_end,'outer_end':self.outer_end,'metadata_processes':getattr(self,'metadata_count',[None])[0],'metadata_process_cap':2048,'authority':False}
                name='runner-'+str(os.getpid())+'.json'
                if not control.path(name).exists():control.write(name,encode(observation))
                request='compare-'+str(os.getpid())+'.json'
                result='comparison-'+str(os.getpid())+'.json'
                if control.path(request).exists() and not control.path(result).exists():
                    value=self.compare(runner,strict_json(control.read(request)))
                    control.write(result,encode(value))
                stop='stop-'+str(os.getpid())+'.json'
                if control.path(stop).exists():
                    request=strict_json(control.read(stop))
                    require(request=={'schema':1,'kind':'ISOLATED_OWNED_STOP','target':target,'input_sha256':self.input_sha256,'config_sha256':digest(self.config),'local_end':self.local_end},'Isolated stop target/input/end mismatch')
                    runner.stop()
        finally:active.session=prior_session

def ordered_inventory(tree,action):
    """Passive path recording at real poll entrances; actual callbacks still run."""
    from . import maintenance_recovery as R
    require(action in (R._command_inventory_original,R.command_inventory),'Finite comparison action')
    poll=R.poll
    require(poll.__module__==R.__name__ and poll.__code__.co_filename==R.__file__,'Foreign namespace poll owner')
    entries=[]
    def record():
        frame=sys._getframe(1)
        if frame.f_code in (R._command_inventory_original.__code__,F._NamespaceRead.collect.__code__):
            require(len(entries)<4096,'Comparison poll-position cap')
            entries.append(str(frame.f_locals['path'].relative_to(tree.root)))
        return poll()
    R.poll=record
    try:return action(tree),entries
    finally:R.poll=poll

def load(config_path,input_path,expected):
    """Read-only until genuine admission; finite object/content/source closure."""
    from .admission import Layout
    from .deployment import Deployment
    from .domain import source_identity
    from . import installation as I
    config_path=F.canonical(Path(config_path));input_path=F.canonical(Path(input_path))
    config=strict_json(read_file(config_path)[0])
    require(reference(config)=={'path':str(input_path),'sha256':expected},'Isolated command/config reference mismatch')
    value=strict_json(read_file(input_path,expected=expected,limit=MAX_INPUT)[0])
    input_shape(value)
    fields(value['config'],{'path','core_sha256'})
    require(value['config']=={'path':str(config_path),'core_sha256':core(config)},'Isolated config core/path mismatch')
    fixture=directory(value['fixture']);require(config_path.is_relative_to(fixture/'configs') and input_path.is_relative_to(fixture/'configs'),'Isolated config/input confinement')
    root=directory(value['root'],under=fixture);require(root==fixture/'domain' and config['root']==str(root),'Isolated root/layout mismatch')
    genesis=strict_json(file_reference(value['genesis'],under=fixture))
    require(value['genesis']['path']==str(root/'domain.json') and genesis.get('mode')=='TEST_ONLY' and genesis.get('domain_id')==config['domain_id'] and genesis.get('generation')==config['generation'],'Production or foreign genesis refused')
    deployment=Deployment(file_reference(value['deployment'],under=fixture))
    require(deployment.path('system')==fixture and deployment.path('scratch')==fixture and deployment.path('state')==root,'Isolated deployment/layout relationship')
    if config.get('deployment'):require(config['deployment']=={'path':value['deployment']['path'],'sha256':value['deployment']['sha256']},'Isolated deployment config differs')
    layout=Layout.isolated(fixture,deployment=deployment)
    directory(value['evidence'],under=fixture);directory(value['control'],under=fixture)
    fields(value['transport'],{'kind','root','max_calls'})
    require(value['transport']['kind']=='FINITE_FAKE_READS_V1' and type(value['transport']['max_calls']) is int and 1<=value['transport']['max_calls']<=MAX_CALLS,'Isolated transport contract')
    require(directory(value['transport']['root'],under=fixture)==fixture/'private-service','Isolated transport path')
    fields(value['timing'],{'started','local_end','outer_end'})
    t=value['timing'];require(all(type(x) in (int,float) and math.isfinite(x) for x in t.values()),'Isolated finite timing')
    require(t['started']<=time.monotonic()<t['local_end']<=t['started']+15 and t['local_end']<=t['outer_end']<=t['started']+35,'Isolated original timing interval')
    ceiling=t['outer_end'];active=CURRENT.get()
    if active is not None:ceiling=min(ceiling,active.deadline)
    inherited=os.environ.get('AIEB_PARENT_DEADLINE')
    if inherited is not None:
        bound=float(inherited);require(math.isfinite(bound),'Isolated inherited end');ceiling=min(ceiling,bound)
    I.require_entry();proof=sys._aieb_native_prestart
    ceiling=min(ceiling,proof['deadline']);end=min(t['local_end'],ceiling,proof['started']+15)
    require(time.monotonic()<end,'Isolated original end expired')
    require(value['source_sha256']==config['source_sha256']==source_identity(),'Isolated source changed')
    fields(value['native'],{'descriptor','launcher'})
    native=config['installation']['native_prestart']
    for key in ('descriptor','launcher'):
        r=value['native'][key]
        require(r=={'path':native[key],'sha256':native[key+'_sha256'],'object':native['objects'][native[key]]},'Isolated native binding mismatch')
        file_reference(r)
    require(proof['descriptor']==native['descriptor'] and proof['sha256']==native['descriptor_sha256'],'Isolated native origin mismatch')
    ctx=Context(config,config_path,input_path,expected,value,fixture,layout,deployment,end,ceiling);ctx.reader=Evidence(ctx)
    return ctx

def metadata_guard():
    """A finite additive audit guard; never supplies process/native evidence.

    Installed only in the dedicated isolated Runner process. CPython audit
    hooks are process-lifetime; this worker is not reused as an administrator.
    The real subprocess.run/Popen, OS argv and identity parsing are unchanged.
    """
    count=[0]
    def audit(event,args):
        if event!='subprocess.Popen':return
        argv=args[1]
        require(type(argv) in (list,tuple) and (argv==['/usr/sbin/sysctl','-n','kern.boottime'] or
                len(argv)==9 and argv[0:2]==['/bin/ps','-p'] and str(argv[2]).isdigit() and argv[3:]==['-o','uid=','-o','lstart=','-o','command=']), 'Isolated metadata executable refused')
        count[0]+=1;require(count[0]<=2048,'Isolated metadata process cap')
    return audit,count

def run(config_path,input_path,expected):
    from .lifecycle import open_runtime
    primary=None;domain=None
    # Startup is included by native proof and the supplied original data end.
    with deadline_scope(seconds=15,category='ISOLATED_RUNNER'):
        ctx=load(config_path,input_path,expected)
        audit,metadata_count=metadata_guard();sys.addaudithook(audit);ctx.metadata_count=metadata_count
        from .metadata_gate import Gate
        with Gate(ctx), tighten_deadline(ctx.local_end):
            try:
                domain,runner=open_runtime(config_path,isolated=ctx)
                ctx.run(runner)
            except BaseException as error:primary=error;raise
            finally:
                if domain is not None:
                    try:domain.close()
                    except BaseException as error:
                        if primary is None:raise
                        F.retain_errors(primary,[error],1,'isolated_close_errors','Isolated close: ')
