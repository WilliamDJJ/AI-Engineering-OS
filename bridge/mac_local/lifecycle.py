"""Owned current-user lifecycle and observation consumers; deployment is gated.

The same consumer is exercised with an isolated launchctl boundary. Native
bootstrap is reached only with live admission and actual M2/M3 review receipts.
"""
from __future__ import annotations
import os
from pathlib import Path
from .deployment import Deployment
from .installation import argv as service_argv, process_argv
import plistlib
import subprocess
import time
import datetime as dt
import re
import sqlite3
from . import platform_service as platform
from .domain import OwnedTree,GateClosed,checked_path,identity
from .fs_identity import matches,runtime
from .local import Rejected,fields,strict_json,now
from .admission import load_admission,digest
from .protocol.rendering import canonical_json_bytes,content_sha256


def coordinator_mutation(boundary):
    from .scope import task_context
    if boundary.production and task_context():raise GateClosed('Task evidence reads do not authorize native lifecycle mutations')


def service_settings(admission):
    service=admission.config['service']
    fields(service,{'interpreter','interpreter_sha256','program','cli','cli_sha256','cwd','logs','launchagents'},{'profile'})
    if 'profile' in service:
        if not admission.native or service['profile']!=admission.deployment.value['profile']:raise GateClosed('Unapproved service authentication selector')
    for name in (('interpreter','cli') if admission.config['schema_version']==4 else ('interpreter','program','cli')):
        p=checked_path(Path(service[name]))
        if not p.is_file():raise Rejected('Pinned executable/program file required')
    if admission.config['schema_version']==4:
        from .installation import verify
        verify(admission.config,consumer_binding=getattr(admission,"consumer_binding",None))
    elif service['program']!=str(admission.deployment.path('system')/'bridge/mac_local/runner.py'):
        raise Rejected('Historical runner path differs')
    for name in ('interpreter','cli'):
        if content_sha256(Path(service[name]).read_bytes())!=service[name+'_sha256']:
            raise Rejected('Pinned executable changed')
    layout=admission.layout
    expected_cwd=(layout.system/'private-service' if layout.test else
                  Path(admission.deployment.value['service_paths']['cwd']))
    expected_agents=layout.system/'LaunchAgents' if layout.test else Path(admission.deployment.value['service_paths']['launchagents'])
    allowed_logs={str(layout.domain_root/'logs')}
    if admission.evolved:allowed_logs.add(str(expected_cwd/'logs'))
    if service['cwd']!=str(expected_cwd) or service['launchagents']!=str(expected_agents) or service['logs'] not in allowed_logs:
        raise Rejected('Service paths outside exact owned configuration')
    cwd=OwnedTree(Path(service['cwd']))
    # CLI may discover a task marker in an ancestor. Never delete one to launch.
    for ancestor in (cwd.root,*cwd.root.parents):
        if (ancestor/'.multica/daemon_task_context.json').exists():
            raise GateClosed('Service working context overlaps a managed task')
        if layout.test and ancestor==layout.system:
            break
    return service


def prepare_logs(service):
    """Prepare only the reviewed stream destination; never copy old logs."""
    path=checked_path(Path(service['logs']),exists=False)
    parent=OwnedTree(path.parent);parent.mkdir(path.name);tree=OwnedTree(path)
    for name in ('stdout.log','stderr.log'):
        p=tree.path(name)
        if not p.exists():tree.write(name,b'')
        st=p.stat()
        if not p.is_file() or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:raise Rejected('Unsafe standard stream destination')


class NativeLaunchctl:
    production=True
    def call(self, operation, target, *, timeout=15):
        from .health import remaining,poll
        timeout=remaining(timeout)
        if operation!='print':coordinator_mutation(self)
        if operation not in ('bootstrap','kickstart','print','bootout'):
            raise Rejected('Unsupported lifecycle verb')
        domain='gui/'+str(os.getuid())
        argv=['/bin/launchctl',operation]
        if operation=='bootstrap':argv += [domain,target]
        else:argv += [domain+'/'+target]
        try:
            cp=subprocess.run(argv,capture_output=True,timeout=timeout,check=False)
        except (OSError,subprocess.TimeoutExpired) as error:
            raise Rejected('Lifecycle outcome unknown; reconcile exact label') from error
        poll()
        if len(cp.stdout)>1_048_576 or len(cp.stderr)>1_048_576:
            raise Rejected('Lifecycle output bound exceeded')
        # Status has no credential-bearing environment because plist contains none.
        value={'returncode':cp.returncode,'stdout':cp.stdout.decode(errors='replace'),'stderr':cp.stderr.decode(errors='replace')}
        if operation=='print':
            match=re.search(rb'(?m)^\s*pid = ([0-9]+)\s*$',cp.stdout)
            value['pid']=int(match.group(1)) if match else None
            value['absent']=cp.returncode!=0 and b'Could not find service' in cp.stderr
            for key,pattern in [('plist_path',rb'(?m)^\s*path = (.+)$'),('program',rb'(?m)^\s*program = (.+)$')]:
                match=re.search(pattern,cp.stdout);value[key]=match.group(1).decode().strip() if match else None
            match=re.search(rb'(?ms)^\s*arguments = \{\n(.*?)^\s*\}',cp.stdout)
            value['arguments']=[line.decode().strip() for line in match.group(1).splitlines() if line.strip()] if match else None
        return value


class Lifecycle:
    @classmethod
    def attach(cls, config_path, *, reader=None, layout=None, boundary=None,deployment=None,consumer_binding=None):
        """Read-only control attachment while the runner owns SQLite and flock.

        Only install needs a writable Domain. Existing exact-label status/stop,
        restart and observation consume the immutable owner without opening DB.
        """
        permit=load_admission(config_path,reader=reader,layout=layout,deployment=deployment,consumer_binding=consumer_binding)
        instance=object.__new__(cls)
        instance.domain=None;instance.permit=permit
        instance.service=service_settings(permit)
        instance.config_path=checked_path(Path(config_path))
        instance.boundary=boundary or platform.boundary(permit.config)
        if bool(instance.boundary.production)==permit.test:
            raise GateClosed('Native lifecycle cannot attach to isolated evidence')
        instance.tree=OwnedTree(Path(permit.config['root']))
        document=strict_json(instance.tree.read('domain.json'))
        if (document.get('admission_sha256'),matches(instance.tree.root,document.get('root_identity'),permit.config.get('identity_contract')),document.get('domain_id'),document.get('generation'))!=(
            (read_genesis_admission(permit) if permit.evolved else permit.sha),True,permit.config['domain_id'],permit.config['generation']):
            raise GateClosed('Controller domain identity mismatch')
        if any(document.get(k)!=v for k,v in permit.applicability.items()):raise GateClosed('Controller deployment applicability mismatch')
        instance.label=platform.label(permit.config)
        if permit.evolved:
            from .evolution import chain
            chain(instance.tree.root,permit.config,consumer_binding=consumer_binding)
        instance.owner=instance._owned()
        return instance

    def __init__(self, domain, config_path, *, boundary=None):
        domain.check()
        if domain.admission is None:raise GateClosed('Reviewed admission required')
        self.domain=domain
        self.permit=domain.admission
        self.service=service_settings(self.permit)
        self.config_path=checked_path(Path(config_path))
        if strict_json(OwnedTree(self.config_path.parent).read(self.config_path.name))!=self.permit.config:
            raise GateClosed('Service config differs from admitted configuration')
        self.boundary=boundary or platform.boundary(self.permit.config)
        if bool(self.boundary.production)==self.permit.test:
            raise GateClosed('Native lifecycle cannot attach to isolated evidence')
        self.label=platform.label(self.permit.config)
        self.tree=domain.tree
        self.owner=None

    def _milestones(self, refs):
        if self.permit.config.get('fresh_setup'):
            if refs is not None or self.permit.config['fresh_setup']['contract']['service_install'] is not True:raise Rejected('Fresh service needs explicit reviewed install authority')
            return
        self.permit.verify_milestones(self.domain.store,refs)

    def install(self, milestone_refs):
        if self.permit.evolved:raise GateClosed('Use service install with controller-before-writer ownership')
        with self.tree.lock('service-control.lock'):
            return self._install(milestone_refs)

    def _install(self, milestone_refs):
        coordinator_mutation(self.boundary)
        if self.domain is None:raise GateClosed('Install requires exclusive domain ownership')
        self.domain.check();self.permit.recheck();self._milestones(milestone_refs)
        from .runner import launchagent_bytes
        service=self.service
        raw=launchagent_bytes(self.domain,interpreter=service['interpreter'],program=service['program'],
                              config=self.config_path,cwd=service['cwd'],logs=service['logs'])
        agents=checked_path(Path(service['launchagents']),exists=False)
        agents.mkdir(mode=0o700,exist_ok=True)
        tree=OwnedTree(agents)
        name=platform.filename(self.permit.config)
        owner={'domain_id':self.domain.domain_id,'root_identity':self.permit.deployment.identity(self.tree.root),
               'label':self.label,'plist':str(agents/name),'plist_sha256':content_sha256(raw),
               'config_sha256':self.permit.sha,'milestone_refs':milestone_refs,'mode':self.domain.mode}
        owner.update(self.permit.applicability)
        if self.permit.evolved:
            owner['revision']=self.permit.config['revision']
            return install_owned(self,owner,raw)
        if tree.path(name).exists():
            if not self.tree.path('service-owner.json').exists() or strict_json(self.tree.read('service-owner.json'))!=owner:
                raise Rejected('Existing service is not owned; never overwrite')
            if tree.read(name)!=raw:raise Rejected('Owned plist changed')
        # Persist ownership before publish; interrupted publication resumes only
        # this identical owner/plist, never an unrelated existing label.
        self.tree.write('service-owner.json',canonical_json_bytes(owner))
        self.tree.mkdir('logs')
        for logfile in ('stdout.log','stderr.log'):
            path=self.tree.path('logs/'+logfile)
            if not path.exists():self.tree.write('logs/'+logfile,b'')
        tree.write(name,raw)
        self.owner=owner
        return owner

    def _owned(self):
        owner=strict_json(self.tree.read('service-owner.json'))
        if owner.get('domain_id')!=self.permit.config['domain_id'] or owner.get('label')!=self.label or not matches(self.tree.root,owner.get('root_identity'),self.permit.config.get('identity_contract')):
            raise Rejected('Service ownership changed')
        if owner.get('installation_id') and not self.tree.path('install/'+owner['installation_id']+'/result.json').exists():raise Rejected('Installation must finish before controller use')
        if self.permit.evolved and owner.get('revision')!=self.permit.config['revision']:raise Rejected('Owned service revision changed')
        if owner.get('config_sha256')!=self.permit.sha:
            raise Rejected('Service configuration changed')
        if any(owner.get(k)!=v for k,v in self.permit.applicability.items()):raise GateClosed('Service deployment applicability drift')
        path=Path(owner['plist'])
        if path!=Path(self.service['launchagents'])/platform.filename(self.permit.config):
            raise Rejected('Service plist ownership changed')
        removal=removal_record(self.tree,owner) if self.permit.evolved else None
        if removal and removal[1] is not None:
            if path.exists():raise Rejected('Removed plist reappeared without an owned install')
            return owner
        try:
            raw=OwnedTree(path.parent).read(path.name)
        except FileNotFoundError as error:
            if removal:return owner
            raise Rejected('Owned service plist is absent without a removal intent') from error
        if content_sha256(raw)!=owner['plist_sha256']:
            raise Rejected('Service plist ownership changed')
        return owner

    def operation(self, operation):
        with self.tree.lock('service-control.lock'):
            return self._operation(operation)

    def _operation(self, operation):
        if operation!='print':coordinator_mutation(self.boundary)
        if self.permit.evolved:return controlled_operation(self,operation)
        owner=self._owned()
        if operation not in ('bootstrap','kickstart','print','bootout'):
            raise Rejected('Unsupported lifecycle verb')
        if operation in ('bootstrap','kickstart'):
            self.permit.recheck()
            # Installed verified owner includes the exact review receipts; repeat
            # author/hash readback even after controller has released the store.
            for ref in owner['milestone_refs'].values():
                self.permit._comment(ref,self.permit.deployment.binding('reviewer'),'agent')
            if self.domain is not None and not self.domain.closed:
                self.domain.close()  # release the same writer lock before startup
        key='service-'+operation
        sequence=0
        if operation!='print':
            pending=self.tree.path(key+'-intent.json')
            if pending.exists():
                previous=strict_json(self.tree.read(key+'-intent.json'))
                if not self.tree.path(key+'-result.json').exists():
                    raise Rejected('Prior lifecycle outcome unknown; query exact label before retry')
                result=strict_json(self.tree.read(key+'-result.json'))
                if result.get('sequence')!=previous['sequence']:
                    raise Rejected('Prior lifecycle outcome unknown; stale result cannot permit retry')
                sequence=previous['sequence']
            sequence+=1
            self.tree.write(key+'-intent.json',canonical_json_bytes({'sequence':sequence,'label':self.label,'operation':operation}),replace=True)
        result=self.boundary.call(operation,owner['plist'] if operation=='bootstrap' else self.label)
        if operation!='print':
            self.tree.write(key+'-result.json',canonical_json_bytes({'sequence':sequence,'result':result}),replace=True)
        return result

    def rollback(self):
        with self.tree.lock('service-control.lock'):
            return self._rollback()

    def _rollback(self):
        coordinator_mutation(self.boundary)
        owner=self._owned()
        result=self._operation('bootout')
        if result['returncode']!=0:raise Rejected('Stop unconfirmed; retain owned service')
        # Only the exact verified current-user plist is removed; domain/history stays.
        self._owned()
        Path(owner['plist']).unlink()
        OwnedTree.sync_dir(Path(owner['plist']).parent)
        return {'label':self.label,'stopped':True,'plist_removed':True,'state_retained':True}

    def observe(self, kind, *, clock=time.monotonic, sleep=time.sleep, interval=5):
        if kind not in ('final','recovery') or not 0<interval<=30:raise Rejected('Invalid observation window')
        if self.boundary.production and (clock is not time.monotonic or sleep is not time.sleep):
            raise Rejected('Native observations require real time')
        if self.permit.evolved:return observe_evolved(self,kind,clock=clock,sleep=sleep,interval=interval)
        minimum=1800 if kind=='final' else 900
        started=clock(); samples=[]; expected_pid=None; previous_stamp=None; counters=None
        while True:
            status=self.operation('print')
            sample=strict_json(self.tree.read('runner-status.json'))
            expected_mode='TEST_ONLY' if self.permit.test else 'LIVE_REVIEWED'
            if status['returncode']!=0 or sample.get('domain')!={'domain_id':self.permit.config['domain_id'],'generation':self.permit.config['generation']} or sample.get('errors') or sample.get('unknown')!=0 or sample.get('mode')!=expected_mode:
                raise Rejected('Observation unhealthy')
            if self.boundary.production:
                stamp=dt.datetime.fromisoformat(sample['at'].replace('Z','+00:00'))
                age=(dt.datetime.now(dt.timezone.utc)-stamp).total_seconds()
                if age<0 or age>max(30,interval*3) or sample['at']==previous_stamp:
                    raise Rejected('Observation status is stale')
                if status.get('pid')!=sample['pid']:
                    raise Rejected('Service PID differs from runner')
                os.kill(sample['pid'],0)
            if sample['lock_identity']!=runtime(self.tree.path('runner.lock')):
                raise Rejected('Observation lock identity drift')
            current=(sample['requests'],sample['unknown'],sample['effects'])
            if counters is not None and counters!=current:
                raise Rejected('Unexpected work during healthy observation')
            counters=current;previous_stamp=sample['at']
            if expected_pid is None:expected_pid=sample['pid']
            if sample['pid']!=expected_pid:raise Rejected('Observation process changed; restart the window')
            samples.append({'elapsed':clock()-started,'pid':sample['pid'],'sample_at':sample['at'],
                            'requests':sample['requests'],'unknown':sample['unknown'],'lock_identity':sample['lock_identity']})
            if clock()-started>=minimum:break
            sleep(min(interval,minimum-(clock()-started)))
        value={'kind':kind,'mode':'LIVE_REVIEWED' if self.boundary.production else 'TEST_ONLY',
               'minimum_seconds':minimum,'elapsed_seconds':clock()-started,'samples':samples,'login_reboot':'NOT_RUN'}
        self.tree.write('observation-'+kind+'.json',canonical_json_bytes(value),replace=True)
        return value


def open_runtime(config_path, *, create=False, reader=None, layout=None, transport_factory=None,control_held=False,deployment=None,read_only=False,isolated=None,resume_source=None):
    """Actual config -> acceptance -> owner -> transport -> workflow/runner wiring."""
    if isolated is not None:
        from .isolated_runner import Context,load
        if type(isolated) is not Context or any(x is not None for x in (reader,layout,transport_factory,deployment)) or create or read_only:
            raise GateClosed('Isolated context cannot mix dependencies/create/read mode')
        isolated=load(config_path,isolated.input_path,isolated.input_sha256)
        reader,layout,deployment,transport_factory=isolated.reader,isolated.layout,isolated.deployment,isolated.transport
    permit=load_admission(config_path,reader=reader,layout=layout,deployment=deployment)
    verified_resume = None
    if resume_source is not None:
        if not read_only or create or isolated is not None:
            raise GateClosed('Conversation source verification requires an ordinary read-only view')
        from .conversation import verify_resume_admission
        verified_resume = verify_resume_admission(permit, *resume_source)
        config_file = checked_path(Path(config_path))
        if digest(strict_json(OwnedTree(config_file.parent).read(config_file.name))) != permit.sha:
            raise GateClosed('Configuration changed during conversation source verification')
        # Domain.from_admission reconsumes the admission and opens the SQLite
        # snapshot only after the externally attributed source read completes.
    if 'isolated_runner' in permit.config:
        from .isolated_runner import Evidence
        if not permit.test or type(reader) is not Evidence or transport_factory!=reader.context.transport:
            raise GateClosed('Isolated runtime dependencies cannot be substituted')
        reader.context.before_open(permit)
    settings=service_settings(permit)
    if not permit.test and transport_factory is not None:
        raise GateClosed('Production runtime cannot substitute its transport')
    if read_only:
        from .domain import Domain
        domain=Domain.from_admission(permit,create=create,read_only=True)
        if verified_resume is not None:
            domain.verified_resume_sha256 = verified_resume
    elif permit.evolved and not control_held:
        with OwnedTree(Path(permit.config['root'])).lock('service-control.lock'):
            domain=permit.open(create=create)
    else:domain=permit.open(create=create)
    try:
        from .provider import CliTransport,ScopedProvider
        from .workflow import Workflow
        from .runner import Runner
        if permit.test:
            if transport_factory is None:raise GateClosed('Isolated runtime needs an isolated transport')
            transport=transport_factory(domain,Path(settings['cwd']))
        else:
            transport=CliTransport(domain,executable=settings['cli'],cwd=settings['cwd'],
                server_url=permit.deployment.value['endpoint'],executable_sha256=settings['cli_sha256'],auth_context='service',profile=settings.get('profile'))
        provider=ScopedProvider(domain,transport)
        if read_only:
            from types import SimpleNamespace
            return domain,SimpleNamespace(workflow=Workflow(domain,provider))
        workflow=Workflow(domain,provider)
        runner=Runner(domain,workflow)
        if permit.config.get('relay',{}).get('enabled'):
            from .relay_connection import attach
            attach(domain,workflow,runner=runner)
        return domain,runner
    except BaseException as primary:
        try:domain.close()
        except BaseException as cleanup:
            from .fs_identity import retain_errors
            retain_errors(primary,[cleanup],1,'runtime_close_errors','Runtime close: ')
        raise


from contextlib import contextmanager


@contextmanager
def open_predecessor_read(config_path, *, consumer_binding, reader, layout=None,
                          deployment=None, transport_factory=None):
    """Fresh compatibility view, confined to the original fault-control lock."""
    from .predecessor_read import Binding
    from .domain import Domain
    from .provider import CliTransport, ScopedProvider
    from .workflow import Workflow
    from types import SimpleNamespace
    if type(consumer_binding) is not Binding or reader is not consumer_binding.reader:
        raise GateClosed('Explicit authenticated reader binding required')
    target=consumer_binding.value()['target']
    if str(config_path)!=target['config']['path']:
        raise GateClosed('Predecessor read path differs')
    domain=None;primary=None
    with OwnedTree(Path(target['root'])).lock('fault-control.lock'):
        try:
            permit=load_admission(config_path,reader=reader,layout=layout,deployment=deployment,
                                  consumer_binding=consumer_binding)
            settings=service_settings(permit)
            if not permit.test and transport_factory is not None:
                raise GateClosed('Production read cannot substitute transport')
            domain=Domain.from_admission(permit,read_only=True)
            if permit.test:
                if transport_factory is None:raise GateClosed('Isolated read needs isolated transport')
                transport=transport_factory(domain,Path(settings['cwd']))
            else:
                transport=CliTransport(domain,executable=settings['cli'],cwd=settings['cwd'],
                    server_url=permit.deployment.value['endpoint'],
                    executable_sha256=settings['cli_sha256'],auth_context='service',
                    profile=settings.get('profile'))
            yield domain,SimpleNamespace(workflow=Workflow(domain,ScopedProvider(domain,transport)))
        except BaseException as error:
            primary=error
            raise
        finally:
            if domain is not None:
                try:domain.close()
                except BaseException as error:
                    if primary is None:raise
                    primary.add_note('Predecessor view close failed: '+repr(error))
                    primary.read_close_error=error


def read_genesis_admission(permit):
    return strict_json(OwnedTree(Path(permit.config['root'])).read('domain.json'))['admission_sha256']

def process_identity(pid,*,timeout=5):
    from .health import remaining,poll
    timeout=remaining(timeout)
    import sys
    if sys.platform=='linux':
        from .linux_platform import process_identity as linux_process
        result=linux_process(pid);poll();return result
    if type(pid) is not int or pid<=1:raise Rejected('Exact owned PID required')
    cp=subprocess.run(['/bin/ps','-p',str(pid),'-o','uid=','-o','lstart=','-o','command='],capture_output=True,timeout=timeout)
    poll()
    if cp.returncode or not cp.stdout.strip():raise Rejected('Process is absent')
    uid,sep,value=cp.stdout.decode().strip().partition(' ')
    if not sep or uid!=str(os.getuid()):raise Rejected('Foreign process owner')
    return value.strip()

def last_control(manager):
    paths=sorted(manager.tree.path('control').glob('*-intent.json')) if manager.tree.path('control').exists() else []
    if not paths:return None,None
    intent=strict_json(manager.tree.read(str(paths[-1].relative_to(manager.tree.root))))
    rel='control/'+str(intent['sequence']).zfill(8)+'-result.json'
    return intent,(strict_json(manager.tree.read(rel)) if manager.tree.path(rel).exists() else None)

def exact_status(manager, *, timeout=15):
    manager._owned()
    from .evolution import chain
    chain(manager.tree.root,manager.permit.config,consumer_binding=getattr(manager.permit,'consumer_binding',None))
    if manager.boundary.production:return manager.boundary.call('print',manager.label,timeout=timeout)
    return manager.boundary.call('print',manager.label)

def stop_target(manager, *, timeout=15, process=True):
    status=exact_status(manager,timeout=timeout)
    if status.get('absent') is True and status.get('returncode')!=0 and status.get('pid') is None:return {'status':status,'process':None}
    args=service_argv(manager.permit.config,manager.config_path)
    if status.get('returncode')!=0 or status.get('absent') is not False or status.get('plist_path')!=manager.owner['plist'] or status.get('program')!=args[0] or status.get('arguments')!=args:raise Rejected('Loaded service does not match owned stop entry')
    observed=None
    if process and status.get('pid') is not None:
        observed=process_identity(status['pid'],timeout=min(5,timeout)) if manager.boundary.production else process_identity(status['pid'])
        if not observed.endswith(' '.join(process_argv(manager.permit.config,manager.config_path))):raise Rejected('Current PID does not execute owned stop arguments')
    return {'status':status,'process':observed}

def classify_start_sample(manager, sample, current, *, boot):
    """Classify one fresh publication only after authenticating its service.

    Missing first identity is observable within the caller's original deadline.
    Malformed identities and unexplained source lineage are never stale samples.
    """
    from . import fs_identity as F, evolution as E
    from .local import canonical_uuid
    if sample is None:return None
    if not isinstance(sample,dict):raise Rejected('Malformed startup publication')
    c=manager.permit.config
    domain=sample.get('domain')
    if (not isinstance(domain,dict) or set(domain)!={'domain_id','generation'} or
            type(domain.get('generation')) is not int or domain['generation']<1 or
            type(sample.get('revision')) is not int or sample['revision']<0 or
            type(sample.get('pid')) is not int or sample['pid']<=1):
        raise Rejected('Malformed startup domain/revision/process')
    canonical_uuid(domain['domain_id'])
    source=sample.get('source_sha256')
    if not isinstance(source,str) or len(source)!=64 or any(x not in '0123456789abcdef' for x in source):
        raise Rejected('Malformed startup source')
    if domain!={'domain_id':c['domain_id'],'generation':c['generation']}:
        raise Rejected('Start status belongs to another domain/generation')
    for key in ('process_identity','boot_identity'):
        val=sample.get(key)
        if val is not None and (not isinstance(val,str) or len(val)>65536):
            raise Rejected('Malformed startup process/boot identity')
    if sample.get('boot_identity') and sample['boot_identity']!=boot:
        raise Rejected('Start publication belongs to another boot')
    pair=(sample['revision'],source)
    if pair!=(c['revision'],c['source_sha256']):
        configs,_=E.chain(manager.tree.root,c,consumer_binding=getattr(manager.permit,'consumer_binding',None))
        if pair not in {(v.get('revision',0),v['source_sha256']) for v in configs.values()}:
            raise Rejected('Start publication has no admitted source lineage')
    lock=sample.get('lock_identity')
    if (not isinstance(lock,list) or len(lock)!=2 or any(type(x) is not int for x in lock) or
            lock!=F.runtime(manager.tree.path('runner.lock'))):
        raise Rejected('Start publication writer lock changed')
    health=sample.get('health')
    if not isinstance(health,dict):raise Rejected('Malformed startup health identity')
    instance=canonical_uuid(health.get('instance_id'))
    # A supplied contradictory field is never an incomplete first publication.
    if sample.get('process_identity') and ((sample['pid']==current['status']['pid']) !=
            (sample['process_identity']==current['process'])):
        raise Rejected('Start publication process replacement or contradictory identity')
    if not sample.get('process_identity') or not sample.get('boot_identity'):
        if pair!=(c['revision'],c['source_sha256']) or sample['pid']!=current['status']['pid']:raise Rejected('Incomplete unrelated startup publication')
        raise Rejected('Complete current process identity required')
    same_pid=sample['pid']==current['status']['pid']
    same_start=sample['process_identity']==current['process']
    if same_pid!=same_start:raise Rejected('Start publication process replacement or contradictory identity')
    if not same_pid:return None
    if pair!=(c['revision'],c['source_sha256']):
        raise Rejected('Current startup publication has wrong revision/source')
    return {k:sample[k] for k in ('domain','revision','source_sha256','pid','process_identity','boot_identity')} | {'instance_id':instance}

def start_target(manager,deadline=None):
    """Authenticate a loaded entry and one stable incarnation, not readiness."""
    def current():
        remaining=15 if deadline is None else deadline-time.monotonic()
        if remaining<=0:raise Rejected('Start confirmation deadline; outcome unknown')
        value=stop_target(manager,timeout=remaining)
        if deadline is not None and time.monotonic()>=deadline:raise Rejected('Start confirmation expired; outcome unknown')
        return value
    first=current()
    if first['status'].get('absent') is not False or first['process'] is None:
        raise Rejected('Start has no authenticated running process; outcome unknown')
    from . import platform_service as P, fs_identity as F
    boot=P.boot_identity();lock=F.runtime(manager.tree.path('runner.lock'))
    pending=False
    try:
        sample=classify_start_sample(manager,
            strict_json(manager.tree.read('runner-status.json')) if manager.tree.path('runner-status.json').exists() else None,
            first,boot=boot)
    except Rejected as error:
        # A real Runner can publish its first health pulse before obtaining its
        # process start identity. Keep the authenticated service incarnation and
        # original deadline while that exact current publication is incomplete.
        if str(error)!='Complete current process identity required':raise
        sample=None;pending=True
    second=current()
    keys=('returncode','absent','pid','plist_path','program','arguments','invocation_id')
    if first['process']!=second['process'] or any(first['status'].get(k)!=second['status'].get(k) for k in keys):
        raise Rejected('Start process incarnation changed during confirmation')
    if P.boot_identity()!=boot or F.runtime(manager.tree.path('runner.lock'))!=lock:raise Rejected('Start boot/writer lock changed')
    if deadline is not None and time.monotonic()>=deadline:raise Rejected('Start confirmation expired after final identity read; outcome unknown')
    return {'status':{k:second['status'].get(k) for k in keys},'process':second['process'],'runner':sample,'identity_pending':pending}

def same_start(saved,current):
    keys=('returncode','absent','pid','plist_path','program','arguments','invocation_id')
    if saved['process']!=current['process'] or any(saved['status'].get(k)!=current['status'].get(k) for k in keys):
        raise Rejected('Pending start observation changed; do not retarget')
    if saved.get('runner') is not None and saved['runner']!=current['runner']:
        raise Rejected('Authenticated runner instance changed or disappeared')

def confirm_start(manager,prefix):
    from .health import CURRENT
    started=time.monotonic();deadline=min(started+15,CURRENT.get().deadline if CURRENT.get() else float('inf'))
    proof=start_target(manager,deadline)
    path=prefix+'-start-observation.json'
    if manager.tree.path(path).exists():same_start(strict_json(manager.tree.read(path)),proof)
    else:manager.tree.write(path,canonical_json_bytes(proof))
    # Keep the original proof byte-exact. An optional first valid status has a
    # separate append-only record; once witnessed it can never be retargeted.
    runner_path=prefix+'-runner-observation.json'
    completion_path=prefix+'-completion-required.json'
    # Append-only refusal pin: seeing an incomplete current publication creates
    # an obligation that absence/old status or same-intent reentry cannot erase.
    completion_required=proof.get('identity_pending',False)
    if manager.tree.path(path).exists():
        completion_required |= strict_json(manager.tree.read(path)).get('identity_pending',False)
    def remember(current):
        nonlocal completion_required
        if manager.tree.path(completion_path).exists():
            same_start(strict_json(manager.tree.read(completion_path)),current)
            completion_required=True
        if current.get('identity_pending'):
            completion_required=True
            if not manager.tree.path(completion_path).exists():
                manager.tree.write(completion_path,canonical_json_bytes(current))
        if manager.tree.path(runner_path).exists():
            if strict_json(manager.tree.read(runner_path))!=current['runner']:raise Rejected('Saved runner instance changed or disappeared')
        elif current['runner'] is not None:manager.tree.write(runner_path,canonical_json_bytes(current['runner']))
    remember(proof)
    def observe(previous):
        while True:
            current=start_target(manager,deadline)
            same_start(proof,current);same_start(previous,current);remember(current)
            if not current['identity_pending'] and (not completion_required or current['runner'] is not None):return current
            # This is only read-only confirmation of the original start intent.
            # It never repeats bootstrap or resets the local/inherited deadline.
            time.sleep(min(.05,max(0,deadline-time.monotonic())))
    current=observe(proof)
    final=observe(current)
    if not 0<=time.monotonic()-started<15:raise Rejected('Start confirmation clock/expiry; outcome unknown')
    return final['status']

def stopped_writer(manager):
    from .evolution import writer_probe
    try:
        with writer_probe(manager.tree.root):pass
    except BlockingIOError as error:raise Rejected('Owned child/writer remains; no ownership handoff') from error


def confirm_stop(manager,before,observations):
    # Poll read-only status, never replay bootout. The original 15s control
    # ceiling also bounds individual native reads to the remaining deadline.
    start=time.monotonic();deadline=start+15
    while True:
        remaining=deadline-time.monotonic()
        if remaining<=0:raise Rejected('Stop confirmation deadline; outcome remains unknown')
        current=stop_target(manager,timeout=remaining,process=False)['status']
        elapsed=time.monotonic()-start;observations.append({'elapsed':elapsed,'status':current})
        if elapsed<0 or elapsed>=15:raise Rejected('Stop confirmation interrupted/expired; outcome remains unknown')
        if current.get('absent') is True:
            try:stopped_writer(manager)
            except Rejected:
                if time.monotonic()>=deadline:raise
            else:return current
        if current.get('pid') not in (None,before['status'].get('pid')):raise Rejected('Stop target PID changed; outcome remains unknown')
        time.sleep(max(0,min(.25,deadline-time.monotonic())))

def control_error(error):
    cause=error.__cause__ or error
    value={'type':type(cause).__name__,'message':str(cause)}
    for key in ('stdout','stderr'):
        raw=getattr(cause,key,None)
        if raw is not None:value[key]=raw.decode(errors='replace') if isinstance(raw,bytes) else str(raw)
    return value

def controlled_operation(manager,operation,*,_recovery_start=None):
    read_binding=getattr(manager.permit,'consumer_binding',None)
    if read_binding is not None and operation!='print':
        from .maintenance_recovery import PredecessorStartAuthority
        if type(_recovery_start) is not PredecessorStartAuthority:
            raise GateClosed('Read binding cannot authorize lifecycle effects')
        _recovery_start.verify(manager,operation)
    if operation!='print':coordinator_mutation(manager.boundary)
    owner=manager._owned()
    removal=removal_record(manager.tree,owner)
    if removal and operation in ('bootstrap','kickstart'):raise Rejected('Removed/pending service requires explicit completed reinstall')
    if operation=='print':return exact_status(manager)
    if operation not in ('bootstrap','bootout','kickstart'):raise Rejected('Unsupported service operation')
    previous,result=last_control(manager)
    if previous and (result is None or result.get('sequence')!=previous['sequence']):raise Rejected('Unknown controller intent requires explicit reconciliation')
    manager.permit.recheck()
    before=stop_target(manager) if operation in ('bootout','kickstart') else None
    if operation=='bootout' and before and before['status'].get('absent') is True:
        stopped_writer(manager)
        return {'returncode':0,'confirmed':True,'already_absent':True,'status':before['status']}
    if manager.domain is not None and not manager.domain.closed:manager.domain.close()
    if operation=='bootstrap':stopped_writer(manager)
    if operation=='kickstart' and platform.linux(manager.permit.config):raise Rejected('Linux restart requires confirmed stop and separate start; no automatic restart over children')
    sequence=(previous['sequence'] if previous else 0)+1
    prefix='control/'+str(sequence).zfill(8)
    intent={'sequence':sequence,'operation':operation,'label':manager.label,'config_sha256':manager.permit.sha,'revision':manager.permit.config['revision'],'at':now()}
    if getattr(manager,'recovery_origin',None):intent['recovery_origin']=manager.recovery_origin
    if getattr(manager,'recovery_submission',None):intent['submission_id']=manager.recovery_submission
    manager.tree.write(prefix+'-intent.json',canonical_json_bytes(intent))
    observations=[];returned=None
    try:
        # The process/start/config observation must still match after intent.
        if before:
            current=stop_target(manager)
            keys=('returncode','absent','pid','plist_path','program','arguments')
            if current['process']!=before['process'] or any(current['status'].get(k)!=before['status'].get(k) for k in keys):raise Rejected('Stop target changed before platform call')
        if read_binding is not None:_recovery_start.verify(manager,operation)
        returned=manager.boundary.call(operation,owner['plist'] if operation=='bootstrap' else manager.label)
        manager.tree.write(prefix+'-effect.json',canonical_json_bytes(returned))
        if returned['returncode']!=0:raise Rejected('Native lifecycle command failed; preserve result and reconcile')
        status=confirm_stop(manager,before,observations) if operation=='bootout' else confirm_start(manager,prefix)
    except BaseException as error:
        manager.tree.write(prefix+'-failure.json',canonical_json_bytes({'effect':returned,'observations':observations,'error':control_error(error),'confirmed':False,'at':now()}))
        raise
    value={'sequence':sequence,'operation':operation,'confirmed':True,'status':status,'effect':returned,'observations':observations,'application_transaction_performed':False,'at':now()}
    manager.tree.write(prefix+'-result.json',canonical_json_bytes(value));return {'returncode':0,**value}

def reconcile_control(manager,*,_recovery_start=None):
    if getattr(manager.permit,'consumer_binding',None) is not None:
        from .maintenance_recovery import PredecessorStartAuthority
        if type(_recovery_start) is not PredecessorStartAuthority:
            raise GateClosed('Read binding cannot reconcile a possible lifecycle effect')
        _recovery_start.verify(manager,'bootstrap')
    owner=manager._owned()
    if removal_record(manager.tree,owner):return remove_owned(manager)
    intent,result=last_control(manager);status=exact_status(manager)
    if not intent or result:return {'status':status,'pending':False}
    if (intent.get('config_sha256'),intent.get('label'),intent.get('revision'))!=(manager.permit.sha,manager.label,manager.permit.config['revision']) or intent.get('operation') not in ('bootout','bootstrap','kickstart'):raise Rejected('Controller intent binding differs')
    if intent['operation']=='bootout':
        if not (status.get('absent') is True and status.get('returncode')!=0 and status.get('pid') is None):raise Rejected('Pending stop outcome remains unknown')
        stopped_writer(manager)
    else:status=confirm_start(manager,'control/'+str(intent['sequence']).zfill(8))
    effectpath=manager.tree.path('control/'+str(intent['sequence']).zfill(8)+'-effect.json')
    effect=strict_json(effectpath.read_bytes()) if effectpath.exists() else None
    value={'sequence':intent['sequence'],'operation':intent['operation'],'confirmed':True,'status':status,'at':now(),'reconciled':True,'effect':effect,'application_transaction_performed':False}
    manager.tree.write('control/'+str(intent['sequence']).zfill(8)+'-result.json',canonical_json_bytes(value));return value

def controller(config_path,*,reader=None,layout=None,boundary=None,deployment=None):
    return Lifecycle.attach(config_path,reader=reader,layout=layout,boundary=boundary,deployment=deployment)

def service_command(config_path,verb,*,milestones=None,reader=None,layout=None,boundary=None,transport_factory=None,kind=None,interval=10,require_idle=False,signal_name=None,checkpoint=lambda _:None,deployment=None):
    if verb not in ('diagnose','safe-stop','status','second-instance'):coordinator_mutation(boundary or NativeLaunchctl())
    if verb in ('diagnose','safe-stop'):return safe_containment(config_path,stop=verb=='safe-stop',reader=reader,layout=layout,boundary=boundary,checkpoint=checkpoint,deployment=deployment)
    permit=load_admission(config_path,reader=reader,layout=layout,deployment=deployment)
    if not permit.evolved:raise Rejected('M4 service commands require accepted evolution')
    tree=OwnedTree(Path(permit.config['root']))
    if verb=='observe':return controller(config_path,reader=reader,layout=layout,boundary=boundary,deployment=deployment).observe(kind,interval=interval)
    with tree.lock('service-control.lock'):
        recovery_origin=None
        if verb not in ('status', 'second-instance'):
            from .maintenance_recovery import reject_ordinary
            recovery_origin=reject_ordinary(tree)
        if verb=='install':
            domain,runner=open_runtime(config_path,reader=reader,layout=layout,transport_factory=transport_factory,control_held=True,deployment=deployment)
            try:return Lifecycle(domain,config_path,boundary=boundary)._install(milestones)
            finally:domain.close()
        manager=controller(config_path,reader=reader,layout=layout,boundary=boundary,deployment=deployment)
        manager.recovery_origin=recovery_origin
        if verb=='status':return exact_status(manager)
        if verb=='reconcile':return reconcile_control(manager)
        if verb=='retire-legacy-control':
            from .fault_control import Journal
            from .evolution import writer_probe
            if manager.boundary.production and any(os.environ.get(k) for k in ('MULTICA_TASK_ID','MULTICA_AGENT_ID','MULTICA_TOKEN')):
                raise GateClosed('Only genuine coordinator retires native controls')
            if exact_status(manager).get('absent') is not True:raise Rejected('Legacy retirement requires conclusively stopped owner')
            transition=permit.config.get('control_transition')
            if not transition or transition['kind']!='RETIRE_LEGACY_FAULT_REFERENCES':raise Rejected('Exact reviewed legacy transition required')
            with writer_probe(tree.root):return Journal(tree).retire_legacy(permit.config['revision'],transition['legacy_files'])
        previous,result=last_control(manager)
        if previous and result is None:raise Rejected('Unresolved lifecycle intent; reconcile exact owner first')
        if verb in ('start','stop'):
            if verb=='stop':result=manager._operation('bootout');wait_writer_free(tree.root);return result
            status=exact_status(manager)
            if status.get('returncode')==0:raise Rejected('Service already loaded; inspect/reconcile rather than duplicate start')
            if status.get('absent') is not True:raise Rejected('Service absence is not proven')
            from .fault_control import Journal
            Journal(tree).require_legacy_retired()
            return manager._operation('bootstrap')
        if verb=='rollback':return remove_owned(manager,checkpoint=checkpoint)
        if verb=='second-instance':
            from .evolution import writer_probe
            if exact_status(manager).get('returncode')!=0:raise Rejected('Running owner required for second-instance control')
            try:
                with writer_probe(tree.root):pass
            except BlockingIOError:return {'expected_lock_refusal':True,'provider_calls':0,'state_writes':0}
            raise Rejected('Unexpectedly acquired live service writer')
        if verb=='fault-stop':return fault_stop(manager,signal_name,require_idle)
        raise Rejected('Unknown service command')

def wait_writer_free(root):
    from .evolution import writer_probe
    deadline=time.monotonic()+10
    while True:
        try:
            with writer_probe(root):return
        except BlockingIOError:
            if time.monotonic()>=deadline:raise Rejected('Owned child/writer remains; no ownership handoff')
            time.sleep(.1)

def fault_stop(manager,signal_name,require_idle):
    if platform.linux(manager.permit.config):raise Rejected('Linux non-child abnormal-exit proof unavailable; native fault injection is closed')
    from .fault_control import Journal, ExitWatch, binding, drive
    from .health import assess
    import signal
    if signal_name!='KILL' or not require_idle:raise Rejected('Explicit prepared SIGKILL required')
    if not manager.boundary.production:raise Rejected('Isolated lifecycle cannot signal native processes')
    from .scope import service_profile_args
    profile=service_profile_args(manager.service.get('profile'),deployment=manager.permit.deployment)
    if any(os.environ.get(k) for k in ('MULTICA_TASK_ID','MULTICA_AGENT_ID','MULTICA_TOKEN')):
        raise GateClosed('Task agents cannot inject native faults')
    journal=Journal(manager.tree);journal.require_legacy_retired()
    status=exact_status(manager);sample=strict_json(manager.tree.read('runner-status.json'))
    if status.get('returncode')!=0 or status.get('pid')!=sample.get('pid') or not assess(sample)['healthy']:
        raise Rejected('Current healthy runner required before bounded preparation')
    target=binding(sample);pid=target['pid']
    if target['domain']!={'domain_id':manager.permit.config['domain_id'],'generation':manager.permit.config['generation']} or target['revision']!=manager.permit.config['revision'] or target['source_sha256']!=manager.permit.config['source_sha256']:
        raise Rejected('Control target differs from admitted domain/revision')
    actual=process_identity(pid)
    if actual!=target['process_identity'] or not actual.endswith(' '.join(process_argv(manager.permit.config,manager.config_path))):
        raise Rejected('Actual runner process/config differs')
    argv=[manager.service['cli'],*profile,'daemon','status','--output','json']
    cp=subprocess.run(argv,cwd=manager.service['cwd'],capture_output=True,timeout=15)
    if cp.returncode or cp.stderr.strip():raise Rejected('Cannot verify daemon PID')
    daemon_pid=strict_json(cp.stdout).get('pid')
    if type(daemon_pid) is not int or daemon_pid==pid:raise Rejected('Do not signal daemon/unknown identity')
    def verify():
        current=exact_status(manager);value=strict_json(manager.tree.read('runner-status.json'))
        if current.get('pid')!=pid or current.get('returncode')!=0 or binding(value)!=target or process_identity(pid)!=actual:
            raise Rejected('Target exited/replaced; never retarget')
        age=time.monotonic()-value['health']['sample_mono']
        if not 0<=age<=20 or value['health'].get('stopping') or value['health'].get('clock_fault'):
            raise Rejected('Target liveness/stop/clock identity unavailable')
    # Register the kernel exit observer before request/commit. It survives a
    # fast exit and supplies the wait status, unlike a successful kill syscall.
    latest=strict_json(manager.tree.read('runner-status.json'))
    if binding(latest)!=target or not assess(latest)['healthy']:raise Rejected('Target changed or became unhealthy before request')
    watch=ExitWatch(pid)
    try:verify()
    except BaseException:watch.close();raise
    return drive(journal,target,verify,watch,lambda exact_pid:os.kill(exact_pid,signal.SIGKILL))


def verified_observation_history(tree, db, key, intent, operation, revision, origin):
    """Validate the first response and the independently committed latest pointer."""
    from .conversation import hash_value, receipt_binding
    from .local import canonical_uuid

    prefix = 'submissions/' + canonical_uuid(key) + '/'
    verb = operation['operation']
    fields(intent, {'operation_id', 'input_sha256', 'config_sha256', 'was_running'}, {'recovery_origin'})
    if (intent['operation_id'] != key or type(intent['was_running']) is not bool
            or intent['input_sha256'] != digest(operation) or intent.get('recovery_origin', origin) != origin):
        raise Rejected('Recovered observation intent differs from its command')
    commands = db.execute("SELECT data FROM events WHERE kind='NATIVE_COMMAND' AND key=? LIMIT 2", (key,)).fetchall()
    expected = {'input_sha256': digest(operation), 'operation': verb}
    if [strict_json(row['data'].encode()) for row in commands] != [expected]:
        raise Rejected('Recovered observation lacks its exact committed command')
    if db.execute("SELECT 1 FROM effects WHERE disposition!='COMMITTED' LIMIT 1").fetchone():
        raise Rejected('Unresolved effects prevent recovery readback')
    first = tree.read(prefix + 'operation-result.json')
    first_sha = content_sha256(first)
    final_raw = tree.read(prefix + 'result.json')
    receipt = strict_json(final_raw)
    receipt_binding(receipt, origin)
    if (canonical_json_bytes(receipt) != final_raw or receipt['operation_id'] != key
            or type(receipt['revision']) is not int or receipt['revision'] != revision
            or receipt['resumed'] is not intent['was_running']):
        raise Rejected('Recovered observation final receipt binding differs')
    final_sha = hash_value(receipt['operation_result_sha256'])
    refs = db.execute("SELECT data FROM events WHERE kind='NATIVE_RESULT' AND key=? ORDER BY seq LIMIT 10001", (key,)).fetchall()
    if not 1 <= len(refs) <= 10000:
        raise Rejected('Recovered observation has missing or excessive result history')
    # Intermediate attempts remain append-only. The first and current
    # projections must each identify their own canonical result and blob.
    witnesses = [strict_json(row['data'].encode()) for row in refs]
    if witnesses[0] != {'sha256': first_sha} or witnesses[-1] != {'sha256': final_sha}:
        raise Rejected('Recovered observation pointer differs from committed history')
    for sha, raw in ((first_sha, first), (final_sha, canonical_json_bytes(receipt['result']))):
        value = strict_json(raw)
        if (not isinstance(value, dict) or value.get('operation_id') != key or value.get('operation') != verb
                or canonical_json_bytes(value) != raw or content_sha256(raw) != sha
                or tree.read(prefix + 'observations/' + sha + '.json') != raw):
            raise Rejected('Recovered immutable observation or command differs')
    return receipt, content_sha256(final_raw), (first_sha, final_sha)


def recovered_capture(domain, workflow, request_id):
    """Read the current remote selection and the admitted writer's local projection."""
    from dataclasses import asdict
    from .completed_unit import validate
    from .protocol.handoff import select_eligible_handoff
    from .workflow import validate_handoff_body

    provider = workflow.provider
    row = provider.request(request_id)
    if row['phase'] != 'COMPLETED' or not row['receipt']:
        raise Rejected('Recovered observation needs a committed publication')
    domain.store.read_blob(row['receipt']['sha256'])
    project = provider.project(row['data']['project_key'])
    issue = provider.get_issue(request_id)
    current = select_eligible_handoff(issue=issue, inventory=provider.comments(request_id),
        reviewer_agent_ids=(domain.deployment.binding('reviewer'),),
        handoff_author_agent_ids=(domain.deployment.binding('lead'),))
    if provider.get_issue(request_id) != issue:
        raise Rejected('Issue changed during recovered handoff readback')
    value = row['handoff']
    if current is None:
        if value:
            raise Rejected('Persisted handoff is no longer eligible in the current issue')
        return {'request_id': request_id, 'captured': False, 'handoff': None}
    validate_handoff_body(current.content)
    expected = {'sha256': content_sha256(current.content_utf8),
                'identity': asdict(current.publication_identity), 'review_author_id': current.review_author_id,
                'handoff_author_id': current.handoff_author_id, 'human_done': False, 'mode': domain.mode}
    if value != expected:
        raise Rejected('Current eligible handoff awaits projection by the admitted service writer')
    validate(domain, row, OwnedTree(Path(project['data']['root'])))
    if domain.store.read_blob(value['sha256']) != current.content_utf8:
        raise Rejected('Durable handoff body differs from current issue evidence')
    return {'request_id': request_id, 'captured': True, 'handoff': value, 'root': project['data']['root'],
            'body_relative': '.ai/bridge/outbox/handoffs/' + value['sha256'] + '.md',
            'pointer_relative': '.ai/bridge/outbox/handoffs/' + row['issue_id'] + '-latest.json'}


def repair_observation_tail(tree, db, permit, intent, operation, origin, manager):
    """Complete the interrupted original response before issuing a fresh readback."""
    from .conversation import hash_value
    key, verb = operation['operation_id'], operation['operation']
    prefix = 'submissions/' + key + '/'
    fields(intent, {'operation_id', 'input_sha256', 'config_sha256', 'was_running'}, {'recovery_origin'})
    if (intent['operation_id'] != key or intent['config_sha256'] != permit.sha or intent['input_sha256'] != digest(operation)
            or intent.get('recovery_origin', origin) != origin or type(intent['was_running']) is not bool):
        raise Rejected('Incomplete recovery observation intent differs')
    data_version = db.execute('PRAGMA data_version').fetchone()[0]
    if intent['was_running']:
        previous, returned = last_control(manager) if manager else (None, None)
        if not (previous and returned and returned.get('confirmed') is True and previous.get('operation') == 'bootstrap'
                and previous.get('submission_id') == key and exact_status(manager).get('returncode') == 0):
            raise Rejected('Original service restoration remains unconfirmed')
    commands = db.execute("SELECT data FROM events WHERE kind='NATIVE_COMMAND' AND key=? LIMIT 2", (key,)).fetchall()
    if ([strict_json(row['data'].encode()) for row in commands] != [{'input_sha256': digest(operation), 'operation': verb}]
            or db.execute("SELECT 1 FROM effects WHERE disposition!='COMMITTED' LIMIT 1").fetchone()):
        raise Rejected('Original command or possible effect requires reconciliation')
    witnesses = db.execute("SELECT data FROM events WHERE kind='NATIVE_RESULT' AND key=? ORDER BY seq LIMIT 10001", (key,)).fetchall()
    if not 1 <= len(witnesses) <= 10000:
        raise Rejected('Missing or excessive committed observation history')
    ends = []
    for row in (witnesses[0], witnesses[-1]):
        ref = strict_json(row['data'].encode())
        fields(ref, {'sha256'})
        sha = hash_value(ref['sha256'])
        raw = tree.read('artifacts/' + sha)
        value = strict_json(raw)
        if (not isinstance(value, dict) or value.get('operation_id') != key or value.get('operation') != verb
                or content_sha256(raw) != sha or canonical_json_bytes(value) != raw):
            raise Rejected('Cannot restore the committed observation bytes')
        ends.append((sha, raw))
    if tree.read(prefix + 'operation-result.json') != ends[0][1]:
        raise Rejected('Original immutable observation differs')
    # An interrupted retry has no authority to overwrite any existing content.
    for sha, raw in ends:
        path = prefix + 'observations/' + sha + '.json'
        if tree.path(path).exists() and tree.read(path) != raw:
            raise Rejected('Retained observation differs from its committed bytes')
    from .maintenance_recovery import reject_ordinary
    if reject_ordinary(tree, submission_key=key) != origin or db.execute('PRAGMA data_version').fetchone()[0] != data_version:
        raise Rejected('Recovery proof or committed state changed during original receipt repair')
    for sha, raw in ends:
        tree.write(prefix + 'observations/' + sha + '.json', raw)
    final_sha, raw = ends[-1]
    receipt = {'operation_id': key, 'result': strict_json(raw), 'operation_result_sha256': final_sha,
               'resumed': intent['was_running'], 'revision': permit.config['revision'], 'at': now(),
               'reconstructed': True, 'reconstruction_origin': origin}
    tree.write(prefix + 'result.json', canonical_json_bytes(receipt))


def read_recovered_operation(config_path, permit, tree, intent, operation, origin, *, reader, layout,
                             deployment, transport_factory, expected_project_root, manager):
    """Observe without mutating a terminal proof, native result or service lifecycle."""
    from contextlib import closing
    from .conversation import check_head, load_bound
    from .evolution import db_read
    from .maintenance_recovery import reject_ordinary
    from .native import execution_observation, validate_project_scope

    key, verb = operation['operation_id'], operation['operation']
    with closing(db_read(tree.root)) as live:
        version = live.execute('PRAGMA data_version').fetchone()[0]
        domain, runner = open_runtime(config_path, reader=reader, layout=layout, deployment=deployment,
                                     transport_factory=transport_factory, read_only=True)
        try:
            domain.check()
            if domain.admission.sha != permit.sha or intent['config_sha256'] != permit.sha:
                raise Rejected('Recovery observation admission changed')
            workflow = runner.workflow
            if operation['schema_version'] == 2:
                binding = operation['chat_binding']
                chat, envelope, saved = load_bound(domain, binding['submission_id'])
                if (binding != {'submission_id': envelope['submission_id'], 'envelope_sha256': digest(envelope),
                                'source_decision': saved['source_decision'], 'step': verb,
                                'plan_head_sha256': digest(envelope['plan'])}
                        or operation.get('request_id') != envelope['request_id'] or 'execute' not in envelope['actions']):
                    raise Rejected('Current readback belongs to a different source or operation')
                check_head(chat, envelope)
            validate_project_scope(domain, operation, expected_project_root)
            if not tree.path('submissions/' + key + '/result.json').exists():
                if reject_ordinary(tree, submission_key=key) != origin or live.execute('PRAGMA data_version').fetchone()[0] != version:
                    raise Rejected('Recovery changed before original receipt repair')
                repair_observation_tail(tree, live, permit, intent, operation, origin, manager)
            history = verified_observation_history(tree, domain.store.db, key, intent, operation,
                                                  permit.config['revision'], origin)
            for sha in set(history[2]):
                domain.store.read_blob(sha)
            if verb == 'execute':
                body = execution_observation(workflow, operation)
            elif verb == 'capture':
                body = recovered_capture(domain, workflow, operation['request_id'])
            elif verb == 'inspect':
                body = {'domain': domain.envelope, 'root': str(tree.root), 'root_identity': domain.deployment.identity(tree.root),
                        'requests': domain.store.db.execute('SELECT count(*) FROM requests').fetchone()[0],
                        'effects': domain.store.db.execute('SELECT count(*) FROM effects').fetchone()[0]}
            else:
                raise Rejected('Operation has no read-only recovery observation')
            result = {'operation_id': key, 'operation': verb, 'mode': domain.mode, **permit.applicability, **body}
            if operation['schema_version'] == 2:
                check_head(chat, envelope)
            if reject_ordinary(tree, submission_key=key) != origin:
                raise Rejected('Terminal recovery proof changed during observation')
            domain.check()
            if (verified_observation_history(tree, live, key, intent, operation, permit.config['revision'], origin) != history
                    or live.execute('PRAGMA data_version').fetchone()[0] != version):
                raise Rejected('Recovery history or database changed during observation')
            return {'kind': 'CURRENT_NATIVE_READBACK', 'operation_id': key, 'revision': permit.config['revision'],
                    'historical_receipt_sha256': history[1], 'recovery_origin': origin,
                    'result': result, 'observed_result_sha256': digest(result), 'at': now()}
        finally:
            domain.close()


def submit(config_path,operation,*,private_input=None,fault_after=None,reader=None,layout=None,boundary=None,transport_factory=None,deployment=None,expected_project_root=None):
    from .native import execute_operation
    from .operations import arm_fault
    permit=load_admission(config_path,reader=reader,layout=layout,deployment=deployment)
    if not permit.test:
        from .scope import task_context
        if task_context():raise GateClosed('Task evidence reads do not authorize native submission')
    if private_input is not None and operation.get('operation')!='credential-action':
        raise Rejected('Private ingress requires the matching credential action')
    if not permit.evolved or operation.get('operation')=='init':raise Rejected('Submission needs existing evolved domain')
    from .local import canonical_uuid
    key=canonical_uuid(operation['operation_id']);tree=OwnedTree(Path(permit.config['root']));rel='submissions/'+key
    with tree.lock('service-control.lock'):
        from .maintenance_recovery import reject_ordinary
        recovery_origin=reject_ordinary(tree,submission_key=key)
        manager=None;running=False
        if not tree.path('service-owner.json').exists():
            if tree.path('service-install.json').exists() or (Path(permit.config['service']['launchagents'])/platform.filename(permit.config)).exists():raise Rejected('Missing/foreign service owner; no foreground fallback')
        if tree.path('service-owner.json').exists():
            manager=controller(config_path,reader=reader,layout=layout,boundary=boundary,deployment=deployment);status=exact_status(manager)
            manager.recovery_origin=recovery_origin
            manager.recovery_submission=key
            previous,returned=last_control(manager)
            if previous and returned is None:raise Rejected('Pending service outcome must reconcile before any foreground operation')
            if status.get('returncode')==0:running=True
            elif status.get('absent') is not True:raise Rejected('Cannot establish service ownership state')
            removal=removal_record(tree,manager.owner)
            if removal:
                if removal[1] is None or status.get('absent') is not True:raise Rejected('Removal must complete before foreground submission')
                manager=None;running=False
        if tree.path(rel+'/intent.json').exists():
            intent=strict_json(tree.read(rel+'/intent.json'))
            if intent['input_sha256']!=digest(operation):raise Rejected('Submission identity changed')
            if intent['config_sha256']!=permit.sha:
                if expected_project_root is not None:raise Rejected('Ancestor submission requires explicit current-project readback')
                from .evolution import preserved_submission
                return preserved_submission(permit,operation,intent)
        else:
            intent={'input_sha256':digest(operation),'config_sha256':permit.sha,'was_running':running,'operation_id':key}
            if recovery_origin:intent['recovery_origin']=recovery_origin
            tree.write(rel+'/intent.json',canonical_json_bytes(intent))
        if recovery_origin and tree.path(rel+'/operation-result.json').exists():
            if operation['operation'] in ('capture', 'execute', 'inspect'):
                return read_recovered_operation(config_path, permit, tree, intent, operation, recovery_origin,
                    reader=reader, layout=layout, deployment=deployment, transport_factory=transport_factory,
                    expected_project_root=expected_project_root, manager=manager)
            if expected_project_root is not None:
                from .native import validate_project_scope
                view, _ = open_runtime(config_path, reader=reader, layout=layout, deployment=deployment,
                                       transport_factory=transport_factory, read_only=True)
                try:
                    if view.admission.sha != permit.sha:
                        raise Rejected('Recovery project scope admission changed')
                    validate_project_scope(view, operation, expected_project_root)
                    view.check()
                finally:
                    view.close()
                if reject_ordinary(tree, submission_key=key) != recovery_origin:
                    raise Rejected('Recovery project scope proof changed')
            # Recover an exact durable native response before considering any
            # new stop/start. Recreate missing receipt files from committed bytes.
            from .evolution import db_read
            raw=tree.read(rel+'/operation-result.json');value=strict_json(raw);result_sha=content_sha256(raw)
            db=db_read(tree.root)
            try:
                commands = db.execute("SELECT data FROM events WHERE kind='NATIVE_COMMAND' AND key=? ORDER BY seq", (key,)).fetchall()
                expected = {'input_sha256': digest(operation), 'operation': operation['operation']}
                if [strict_json(row['data'].encode()) for row in commands] != [expected]:
                    raise Rejected('Recovery result lacks its exact native command')
                rows=db.execute("SELECT data FROM events WHERE kind='NATIVE_RESULT' AND key=?",(key,)).fetchall()
                references = [strict_json(row['data'].encode()) for row in rows]
                expected_result = {'sha256': result_sha}
                if expected_result not in references:
                    raise Rejected('Original native response has no committed return association')
                if operation['operation'] not in ('execute', 'capture', 'inspect') and any(ref != expected_result for ref in references):
                    raise Rejected('Committed preparation has conflicting result associations')
                if db.execute("SELECT 1 FROM effects WHERE disposition!='COMMITTED' LIMIT 1").fetchone():
                    raise Rejected('Recovery submission retains unresolved effects')
            finally:db.close()
            if (intent.get('operation_id') != key or type(intent.get('was_running')) is not bool
                    or intent.get('recovery_origin', recovery_origin) != recovery_origin
                    or not isinstance(value,dict) or value.get('operation_id') != key
                    or value.get('operation') != operation['operation'] or canonical_json_bytes(value) != raw):
                raise Rejected('Recovery preparation identity differs')
            observation = rel + '/observations/' + result_sha + '.json'
            if tree.path(rel+'/result.json').exists():
                result=strict_json(tree.read(rel+'/result.json'))
                from .conversation import receipt_binding
                bound_origin = result.get('reconstruction_origin', intent.get('recovery_origin'))
                if bound_origin is not None and bound_origin != recovery_origin:
                    raise Rejected('Original reconstruction proof differs')
                receipt_binding(result, bound_origin)
                if (result.get('operation_id') != key or canonical_json_bytes(result.get('result')) != raw
                        or result.get('operation_result_sha256') != result_sha or type(result.get('revision')) is not int
                        or result['revision'] != permit.config['revision'] or result.get('resumed') is not intent['was_running']
                        or result.get('reconstruction_origin', recovery_origin) != recovery_origin):
                    raise Rejected('Stored submission response changed')
                tree.write(observation, raw)
                return result
            previous,returned=last_control(manager) if manager else (None,None)
            resumed=bool(manager and intent['was_running'])
            if not resumed or (previous and returned and returned.get('confirmed') is True and
                    previous.get('operation')=='bootstrap' and previous.get('submission_id')==key):
                if resumed is not intent['was_running']:
                    raise Rejected('Original service restoration is unconfirmed')
                tree.write(observation, raw)
                result={'operation_id':key,'result':value,'operation_result_sha256':result_sha,'resumed':resumed,
                    'revision':permit.config['revision'],'at':now(),'reconstructed':True,
                    'reconstruction_origin':recovery_origin}
                tree.write(rel+'/result.json',canonical_json_bytes(result));return result
        if running:manager._operation('bootout');wait_writer_free(tree.root)
        domain,runner=open_runtime(config_path,reader=reader,layout=layout,transport_factory=transport_factory,control_held=True,deployment=deployment)
        try:
            if recovery_origin:
                from .health import budget
                with budget(category='ORDINARY_FOREGROUND_IDENTITY'):
                    runner.process_start=process_identity(os.getpid())
                    runner.boot_identity=platform.boot_identity()
                # Append handoff beside the immutable submission intent. The
                # exact foreground writer is observed only after actual open.
                handoff={'recovery_origin':recovery_origin,'foreground':runner.control_target(),
                    'stop_sequence':last_control(manager)[0]['sequence'] if manager else None,
                    'intent_sha256':digest(intent),'operation_id':key}
                path=rel+'/recovery-handoff.json'
                if tree.path(path).exists():
                    if strict_json(tree.read(path))!=handoff:raise Rejected('Foreground recovery handoff changed')
                else:tree.write(path,canonical_json_bytes(handoff))
            if fault_after:arm_fault(domain,runner.workflow,operation,fault_after)
            value=execute_operation(domain,runner.workflow,operation,expected_project_root=expected_project_root,private_input=private_input)
            unresolved=domain.store.db.execute("SELECT count(*) FROM effects WHERE disposition!='COMMITTED'").fetchone()[0]
            if unresolved:raise Rejected('Submission retains unresolved effects; service stays stopped')
            raw=canonical_json_bytes(value);result_sha=content_sha256(raw)
            # The first observation is immutable historical evidence. Capture and
            # execution readback may legitimately advance under the SAME command.
            first=rel+'/operation-result.json'
            if tree.path(first).exists():
                original=tree.read(first)
                if original!=raw:
                    if operation['operation'] not in ('capture','execute','inspect'):raise Rejected('Non-observation result changed')
                    proof=canonical_json_bytes({'sha256':content_sha256(original)}).decode()
                    if not domain.store.db.execute("SELECT 1 FROM events WHERE kind='NATIVE_RESULT' AND key=? AND data=? LIMIT 1",(key,proof)).fetchone():raise Rejected('Original result lacks native command history')
            else:tree.write(first,raw)
            tree.write(rel+'/observations/'+result_sha+'.json',raw)
        finally:domain.close()
        if manager and intent['was_running']:
            # An unresolved resume intent stops here; reconciliation is explicit.
            manager._operation('bootstrap')
        result={'operation_id':key,'result':value,'operation_result_sha256':result_sha,'resumed':bool(manager and intent['was_running']),'revision':permit.config['revision'],'at':now()}
        tree.write(rel+'/result.json',canonical_json_bytes(result),replace=True);return result


def observe_evolved(manager,kind,*,clock=time.monotonic,sleep=time.sleep,interval=10):
    from .health import assess, dependency_window, HealthFailure
    history=None
    if not 5<=interval<=30:raise Rejected('M4 observation sampling must be bounded to 5–30 seconds')
    minimum=1800 if kind=='final' else 900;start=clock();samples=[];signature=None
    previous_mono=start;previous_wall=time.time()
    rel='observations/'+kind+'-'+str(time.time_ns())+'.json'
    value={'kind':kind,'minimum_seconds':minimum,'mode':'LIVE_REVIEWED' if manager.boundary.production else 'TEST_ONLY','login_reboot':'NOT_RUN','samples':samples}
    rejected={'failed_fields':['NO_SAMPLE']}
    try:
        while True:
            # Save structured rejection even if the control/status read fails.
            rejected={'failed_fields':['STATUS_READ_FAILED']}
            status=manager.operation('print');s=strict_json(manager.tree.read('runner-status.json'))
            sampled=clock();wall=time.time()
            rejected=assess(s,monotonic=sampled,wall=wall)
            failed=rejected['failed_fields']
            try:history=dependency_window(s.get('health',{}),start=start,previous=history)
            except HealthFailure as error:failed.append(error.code)
            gap=sampled-previous_mono;wall_gap=wall-previous_wall
            rejected['observation_gap_seconds']=gap
            if gap<0 or gap>interval+2 or abs(gap-wall_gap)>2:failed.append('OBSERVATION_INTERRUPTED')
            previous_mono,previous_wall=sampled,wall
            if status.get('returncode')!=0 or status.get('pid')!=s.get('pid'):failed.append('SERVICE_PID')
            if s.get('errors') or s.get('last_error') or s.get('unknown')!=0 or s.get('held')!=0:failed.append('CORE_HELD')
            if s.get('domain')!={'domain_id':manager.permit.config['domain_id'],'generation':manager.permit.config['generation']} or s.get('revision')!=manager.permit.config['revision'] or s.get('source_sha256')!=manager.permit.config['source_sha256'] or s.get('lock_identity')!=runtime(manager.tree.path('runner.lock')):failed.append('DOMAIN_IDENTITY')
            if s.get('mode')!=('TEST_ONLY' if manager.permit.test else 'LIVE_REVIEWED'):failed.append('MODE')
            if manager.boundary.production:
                try:
                    if process_identity(s['pid'])!=s['process_identity']:failed.append('PROCESS_START')
                    boot=platform.boot_identity()
                    if s.get('boot_identity')!=boot:failed.append('BOOT_IDENTITY')
                except (OSError,ValueError,KeyError,Rejected,subprocess.SubprocessError):
                    failed.append('PROCESS_OR_BOOT_IDENTITY_UNAVAILABLE')
            current=(s['pid'],s['process_identity'],s['boot_identity'],rejected['instance_id'],s['requests'],s['effects'])
            if signature is not None and current!=signature:failed.append('INSTANCE_OR_COUNTS_CHANGED')
            rejected['sample_identity']={k:s.get(k) for k in ('pid','process_identity','boot_identity','domain','revision','source_sha256')}
            rejected['healthy']=not failed
            if failed:raise Rejected('Unhealthy window; structured rejected sample retained')
            signature=current;samples.append({'elapsed':sampled-start,**s})
            if sampled-start>=minimum:break
            sleep(min(interval,minimum-(sampled-start)))
        value.update(result='PASS',elapsed_seconds=clock()-start)
    except BaseException as error:
        from .fs_identity import IdentityViolation
        if isinstance(error,IdentityViolation):
            rejected['identity_failure']=error.diagnostic
            rejected['healthy']=False
            if not rejected['failed_fields']:rejected['failed_fields'].append('OBJECT_IDENTITY')
        elif rejected.get('failed_fields')==['STATUS_READ_FAILED']:
            # Preserve the original exception; classify only this known local
            # lock denial. Arbitrary error text/paths never enter the sample.
            rejected['read_failure']='CONTROL_LOCK_BUSY' if isinstance(error,Rejected) and str(error)=='Another local operation holds the lock' else 'STATUS_READ_FAILED'
        value.update(result='FAILED',elapsed_seconds=clock()-start,rejected_sample=rejected);manager.tree.write(rel,canonical_json_bytes(value));raise
    manager.tree.write(rel,canonical_json_bytes(value));return {**value,'evidence':rel}


def removal_result(owner):
    return {'stopped':True,'plist_removed':True,'state_retained':True,'owner_sha256':digest(owner)}

def removal_record(tree,owner):
    prefix='uninstall/'+digest(owner)
    if not tree.path(prefix+'/intent.json').exists():return None
    intent=strict_json(tree.read(prefix+'/intent.json'))
    fields(intent,{'owner','plist_hex','operation'})
    if intent['owner']!=owner or intent['operation']!='REMOVE_OWNED_PLIST' or content_sha256(bytes.fromhex(intent['plist_hex']))!=owner['plist_sha256']:raise Rejected('Foreign removal evidence')
    result=strict_json(tree.read(prefix+'/result.json')) if tree.path(prefix+'/result.json').exists() else None
    if result is not None and result!=removal_result(owner):raise Rejected('Removal result changed')
    return intent,result

def remove_owned(manager,*,checkpoint=lambda _:None):
    coordinator_mutation(manager.boundary)
    owner=manager._owned();tree=manager.tree;path=Path(owner['plist']);prior=removal_record(tree,owner)
    if prior and prior[1] is not None:
        if exact_status(manager).get('absent') is not True:raise Rejected('Uninstalled label unexpectedly loaded')
        return prior[1]
    manager._operation('bootout');wait_writer_free(tree.root)
    raw=bytes.fromhex(prior[0]['plist_hex']) if prior else OwnedTree(path.parent).read(path.name)
    intent={'owner':owner,'plist_hex':raw.hex(),'operation':'REMOVE_OWNED_PLIST'};prefix='uninstall/'+digest(owner)
    tree.write(prefix+'/intent.json',canonical_json_bytes(intent));checkpoint('uninstall:intent')
    if path.exists():
        if OwnedTree(path.parent).read(path.name)!=raw:raise Rejected('Owned removal target changed')
        path.unlink()
    checkpoint('uninstall:unlink');OwnedTree.sync_dir(path.parent);checkpoint('uninstall:fsync')
    if manager.boundary.call('print',manager.label).get('absent') is not True:raise Rejected('Removal final absence unconfirmed')
    result=removal_result(owner);checkpoint('uninstall:result');tree.write(prefix+'/result.json',canonical_json_bytes(result));return result

def install_owned(manager,base_owner,raw):
    coordinator_mutation(manager.boundary)
    import uuid
    tree=manager.tree;path=Path(base_owner['plist']);pt=OwnedTree(path.parent)
    previous=strict_json(tree.read('service-owner.json')) if tree.path('service-owner.json').exists() else None
    pointer='service-install.json';pending=None
    if tree.path(pointer).exists():
        pointer_value=strict_json(tree.read(pointer));prefix='install/'+pointer_value['id']
        if not tree.path(prefix+'/result.json').exists():pending=strict_json(tree.read(prefix+'/intent.json'))
    if pending:
        owner=pending['owner']
        if {k:v for k,v in owner.items() if k!='installation_id'}!=base_owner or bytes.fromhex(pending['plist_hex'])!=raw or previous not in (pending['previous'],owner):raise Rejected('Pending install differs')
        if path.exists() and (previous!=owner or pt.read(path.name)!=raw):raise Rejected('Foreign partial installation')
    else:
        if previous is None and tree.path(pointer).exists():raise Rejected('Completed installation owner disappeared')
        if previous:
            checked=manager._owned();removal=removal_record(tree,checked)
            if not removal:
                if {k:v for k,v in previous.items() if k!='installation_id'}!=base_owner:raise Rejected('Active install differs')
                manager.owner=previous;return previous
            if removal[1] is None:raise Rejected('Complete removal before reinstall')
        if path.exists():raise Rejected('Unowned existing plist')
        owner={**base_owner,'installation_id':str(uuid.uuid4())};prefix='install/'+owner['installation_id']
        pending={'owner':owner,'previous':previous,'plist_hex':raw.hex()}
        tree.write(prefix+'/intent.json',canonical_json_bytes(pending));tree.write(pointer,canonical_json_bytes({'id':owner['installation_id']}),replace=True)
    if manager.boundary.call('print',manager.label).get('absent') is not True:raise Rejected('Install requires conclusive label absence')
    tree.write('service-owner.json',canonical_json_bytes(owner),replace=previous is not None)
    prepare_logs(manager.service)
    pt.write(path.name,raw);tree.write(prefix+'/result.json',canonical_json_bytes({'installed':True,'owner_sha256':digest(owner)}));manager.owner=owner;return owner


def safe_containment(config_path,*,stop=False,reader=None,layout=None,boundary=None,checkpoint=lambda _:None,deployment=None):
    """Exact owned system containment, independent of business admission.

    Never manufactures application stop success or an activation permit. An
    interrupted system call is reconciled by exact absence; no blind bootout.
    """
    from types import SimpleNamespace
    from .admission import configured_reader,Layout
    from .domain import source_identity,candidate_source_identity
    from .scope import service_profile_args
    from .evolution import read,historical,configuration_path
    path=checked_path(Path(config_path));config=read(path);root=Path(config['root'])
    deployment=Deployment.from_config(config,deployment or (layout.deployment if layout else getattr(reader,'deployment',None)))
    layout=layout or Layout.native(deployment);boundary=boundary or platform.boundary(config)
    if bool(boundary.production)==layout.test:raise Rejected('Containment boundary differs')
    if root!=layout.domain_root or path!=configuration_path(config,layout.system,deployment=deployment):raise Rejected('Foreign containment root/config')
    service=config['service']
    if reader is None:reader=configured_reader(config,deployment=deployment)
    if bool(reader.production)!=bool(boundary.production):raise Rejected('Containment evidence boundary differs')
    historical(config,reader,deployment=deployment)
    # No identity override: validate exact accepted code and executable contract
    # separately from the potentially rejected business data identity.
    if config['source_sha256']!=source_identity() or config['candidate_source_sha256']!=candidate_source_identity():raise Rejected('Containment requires accepted executing source')
    service_settings(SimpleNamespace(config=config,native=True,evolved=True,layout=layout,deployment=deployment))
    tree=OwnedTree(root);owner=read(tree.path('service-owner.json'))
    contract=config.get('identity_contract')
    from .fresh import creation
    root_proof=(creation(config,deployment,include_db=False)['objects'][str(root)] if config.get('fresh_setup') else config['genesis']['root_identity'])
    if not matches(root,root_proof,contract) or not matches(root,owner.get('root_identity'),contract):raise Rejected('Containment root ownership changed')
    if contract:
        for p in (layout.system,tree.path('runner.lock')):
            if not matches(p,contract['objects'][str(p)]['persistent']):raise Rejected('Containment system/lock ownership changed')
    label=platform.label(config);plistpath=Path(service['launchagents'])/platform.filename(config)
    raw=OwnedTree(plistpath.parent).read(plistpath.name);plist=platform.decode(config,raw)
    args=service_argv(config,path)
    if (owner.get('domain_id'),owner.get('label'),owner.get('config_sha256'),owner.get('revision'),owner.get('plist'),owner.get('plist_sha256'))!=(config['domain_id'],label,digest(config),config['revision'],str(plistpath),content_sha256(raw)):raise Rejected('Containment owner/plist/config mismatch')
    if plist.get('Label')!=label or plist.get('ProgramArguments')!=args or plist.get('WorkingDirectory')!=service['cwd'] or plist.get('StandardOutPath')!=str(Path(service['logs'])/'stdout.log') or plist.get('StandardErrorPath')!=str(Path(service['logs'])/'stderr.log'):raise Rejected('Foreign service entry')
    def target():
        status=boundary.call('print',label)
        if status.get('absent') is True:return {'status':status,'process':None}
        if status.get('returncode')!=0 or status.get('plist_path')!=str(plistpath) or status.get('program')!=args[0] or status.get('arguments')!=args:raise Rejected('Loaded service does not match owned entry')
        process=None
        if status.get('pid') is not None:
            process=process_identity(status['pid'])
            if not process.endswith(' '.join(args)):raise Rejected('Current PID does not execute owned arguments')
        return {'status':status,'process':process}
    before=target()
    try:
        permit=load_admission(path,reader=reader,layout=layout,deployment=deployment)
        from .identity_upgrade import require_enrolled
        require_enrolled(config,deployment=deployment)
        from .evolution import chain
        chain(root,config)
        admitted=True;reason=None
    except (Rejected,sqlite3.DatabaseError,OSError,KeyError,TypeError,ValueError) as error:
        admitted=False;reason=(type(error).__name__+': '+str(error))[:1024]
    diagnosis={'kind':'EXACT_OWNED_DIAGNOSIS','business_identity_valid':admitted,'business_error':reason,'business_permit':False,'label':label,'config_sha256':digest(config),'before':before}
    if not stop:return diagnosis
    if boundary.production and any(os.environ.get(k) for k in ('MULTICA_TASK_ID','MULTICA_AGENT_ID','MULTICA_TOKEN')):raise GateClosed('Only genuine coordinator performs native safety containment')
    base='containment/'+digest(config)
    with tree.lock('service-control.lock'):
        from .maintenance_recovery import reject_ordinary
        reject_ordinary(tree)
        # Serialize control using the existing lock. A runner can still own its
        # writer; never acquire a second business writer to stop that runner.
        previous=sorted(tree.path(base).glob('*/intent.json')) if tree.path(base).exists() else []
        if [p.parent.name for p in previous]!=[str(i).zfill(8) for i in range(1,len(previous)+1)]:raise Rejected('Containment history gap')
        sequence=len(previous) or 1
        prefix=base+'/'+str(sequence).zfill(8)
        if previous and tree.path(prefix+'/result.json').exists() and before['status'].get('absent') is not True:
            sequence+=1;prefix=base+'/'+str(sequence).zfill(8)
        resultpath=tree.path(prefix+'/result.json');intentpath=tree.path(prefix+'/intent.json')
        if resultpath.exists():
            result=read(resultpath)
            if target()['status'].get('absent') is not True:raise Rejected('Completed safety containment target reappeared; explicit new diagnosis required')
            return result
        pending=intentpath.exists()
        current=target()
        if pending:
            intent=read(intentpath)
            if intent.get('label')!=label or intent.get('config_sha256')!=digest(config):raise Rejected('Foreign containment intent')
            if current['status'].get('absent') is not True:raise Rejected('System containment outcome unknown; never repeat automatically')
            effect={'operation':'bootout','returncode':None,'reconciled_absence':True}
        else:
            if current!=before:raise Rejected('Containment target changed before intent')
            intent={**diagnosis,'kind':'EXACT_OWNED_SYSTEM_STOP','application_control_success':False}
            tree.write(prefix+'/intent.json',canonical_json_bytes(intent));checkpoint('containment-intent')
            if target()!=before:raise Rejected('Containment PID/instance changed before platform call')
            effect=({'operation':'NONE_ALREADY_ABSENT'} if before['status'].get('absent') is True else {'operation':'bootout',**boundary.call('bootout',label)})
            checkpoint('containment-effect')
        after=target()
        if after['status'].get('absent') is not True:raise Rejected('System stop outcome unconfirmed')
        wait_writer_free(root)
        result={'kind':'SYSTEM_CONTAINMENT','label':label,'config_sha256':digest(config),'effect':effect,'after':after,'application_control_success':False,'business_admitted':False}
        tree.write(prefix+'/result.json',canonical_json_bytes(result));checkpoint('containment-result');return result
