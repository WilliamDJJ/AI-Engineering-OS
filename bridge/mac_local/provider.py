"""Fixed, scoped CLI adapter. No project enumeration or generic mutation port.

CliTransport is unavailable from a TEST_ONLY domain. Protocol tests inject an
in-memory transport; OwnedChild separately tests real process/lock semantics.
"""
from __future__ import annotations
from dataclasses import asdict, fields
from contextlib import nullcontext, contextmanager
from contextvars import ContextVar
import os
import math
import re
import selectors
import signal
import subprocess
import time
from pathlib import Path
from .domain import GateClosed,OwnedTree,remote_id,identity
from .local import Rejected, strict_json, MAX_BYTES, canonical_uuid,now
from .health import CURRENT, HealthFailure, OPERATION_LIMIT, bounded
from .protocol.records import IssueRecord, CommentRecord, CompleteCommentInventory
from .protocol.rendering import content_sha256

_DEPENDENCY_CALLER = ContextVar('exact_routing_dependency_caller', default=None)

class UnsupportedLookup(Rejected):
    pass


class OwnedChild:
    """Bounded foreground subprocess; exact process group and inherited lock fd.

    No parent-death unlock: the child retains flock until exit even after SIGKILL
    of the runner. Timeout kills/reaps only the group created by this invocation.
    """
    def __init__(self, domain=None):
        self.domain = domain

    @staticmethod
    def _confirm_collection(proc, eof, end):
        """Check both pipes and group disappearance within the original collection window."""
        pending = {stream.fileno() for stream in (proc.stdout, proc.stderr) if stream not in eof}
        for fd in pending:
            os.set_blocking(fd, False)
        while True:
            if proc.returncode is None:
                proc.poll()
            for fd in tuple(pending):
                try:
                    part = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not part:
                    pending.remove(fd)
            try:
                os.killpg(proc.pid, 0)  # Observation only after reaping.
            except ProcessLookupError:
                if not pending and proc.returncode is not None:
                    if time.monotonic() > end:
                        raise HealthFailure('CHILD_COLLECTION_DEADLINE')
                    return
            left = end - time.monotonic()
            if left <= 0:
                raise HealthFailure('CHILD_COLLECTION_UNCONFIRMED')
            time.sleep(min(.005, left))

    def run(self, argv, cwd, *, timeout=30, category="PROVIDER", output_limit=MAX_BYTES,
            work_end=None, collect_end=None):
        scope = CURRENT.get()
        session = scope.session if scope else None
        if self.domain:
            self.domain.check()
            if self.domain.stopping:raise HealthFailure("CANCELLED")
        if scope:scope.poll()
        started=time.monotonic()
        deadline=min(started+min(timeout,OPERATION_LIMIT) if scope else started+timeout, scope.deadline if scope else float("inf"))
        bounded_collection = work_end is not None or collect_end is not None
        if bounded_collection:
            if (scope is None or not all(type(v) in (int, float) and math.isfinite(v) for v in (work_end, collect_end))
                    or not work_end < collect_end <= scope.deadline):
                raise HealthFailure('INVALID_CHILD_DEADLINES')
            deadline = min(deadline, work_end)
        if session:
            scope.reads[category if category in ('PROVIDER_READ','ADMISSION_READ','PROVIDER_EFFECT') else 'OTHER'] = scope.reads.get(category if category in ('PROVIDER_READ','ADMISSION_READ','PROVIDER_EFFECT') else 'OTHER',0)+1
            session.operation={"category":category if category in ('PROVIDER_READ','ADMISSION_READ','PROVIDER_EFFECT') else 'OTHER',
                               "start_mono":started,"state":"INCOMPLETE","launched":False,"phase":"CHILD_SPAWN"}
        proc = selector = None
        counted = False
        group_unresolved = False
        failure = None
        cleanup_errors = []
        eof = set()
        try:
            if bounded_collection:
                scope.poll()
                if time.monotonic() >= deadline:
                    raise HealthFailure('OPERATION_TIMEOUT')
            proc = subprocess.Popen(argv, cwd=cwd, shell=False, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, start_new_session=True,
                                    pass_fds=(self.domain.fd,) if self.domain else (),
                                    stdin=subprocess.DEVNULL if bounded_collection else None)
            if session:session.operation.update(launched=True,phase='CHILD_SETUP')
            # Ownership starts at successful spawn, before any fallible setup.
            if self.domain:
                self.domain.owned_children=getattr(self.domain,'owned_children',0)+1
                counted=True
            buffers = {proc.stdout: bytearray(), proc.stderr: bytearray()}
            selector = selectors.DefaultSelector()
            for stream in buffers:
                selector.register(stream, selectors.EVENT_READ)
            if session:session.operation['phase']='CHILD_POLL'
            while selector.get_map():
                if self.domain and self.domain.stopping:raise HealthFailure('CANCELLED')
                if scope:scope.poll()
                if time.monotonic() >= deadline:raise HealthFailure('OPERATION_TIMEOUT')
                for key, _ in selector.select(min(.1, max(0, deadline-time.monotonic()))):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        eof.add(key.fileobj)
                        selector.unregister(key.fileobj)
                        continue
                    if len(buffers[key.fileobj]) + len(chunk) > output_limit:
                        raise Rejected('Child output bound exceeded' if bounded_collection else 'Provider output bound exceeded; outcome unknown')
                    buffers[key.fileobj].extend(chunk)
            if session:session.operation['phase']='CHILD_WAIT'
            while proc.poll() is None:
                if self.domain and self.domain.stopping:raise HealthFailure('CANCELLED')
                if scope:scope.poll()
                if time.monotonic()>=deadline:raise HealthFailure('OPERATION_TIMEOUT')
                time.sleep(min(.05, max(0, deadline-time.monotonic())) if bounded_collection else .05)
            if session:session.operation['phase']='CHILD_POSTCHECK'
            if self.domain and self.domain.stopping:raise HealthFailure('CANCELLED')
            if scope:scope.poll()
            if time.monotonic()>=deadline:raise HealthFailure('OPERATION_TIMEOUT')
            result = proc.returncode, bytes(buffers[proc.stdout]), bytes(buffers[proc.stderr])
        except BaseException as error:
            failure = error
            if session:session.record_failure(error,operation=session.operation['phase'])
        finally:
            def attempt(action):
                try:action()
                except BaseException as error:cleanup_errors.append(error)
            if proc is not None:
                # An unreaped child reserves its PID/group. Never signal a PID
                # after poll/wait has reaped it (it may have been reused).
                if proc.returncode is None:
                    try:
                        if bounded_collection and os.getpgid(proc.pid) != proc.pid:
                            raise HealthFailure('CHILD_GROUP_IDENTITY_CHANGED')
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:pass
                    except BaseException as error:
                        group_unresolved = True
                        cleanup_errors.append(error)
                        attempt(proc.kill)
                    attempt(lambda:proc.wait(timeout=max(0, min(3, collect_end-time.monotonic())) if bounded_collection else 3))
                elif failure is not None:
                    # A late interruption after poll reaped the leader gives
                    # us no safe signal authority over a potentially reused
                    # group ID. Do not infer group exit from that returncode.
                    group_unresolved = True
                if bounded_collection:
                    attempt(lambda:self._confirm_collection(proc, eof, collect_end))
                if selector is not None:attempt(selector.close)
                for stream in (proc.stdout,proc.stderr):
                    if stream is not None:attempt(stream.close)
                if bounded_collection and cleanup_errors and failure is None and proc.returncode:
                    failure = Rejected(f'Child exited {proc.returncode} before terminal collection failed')
                if counted:
                    if proc.returncode is not None and not group_unresolved:self.domain.owned_children-=1
                    else:
                        # The counter represents the whole invocation/group,
                        # not just its leader. A direct-child fallback cannot
                        # discharge a failed group-termination obligation.
                        # This instance never resumes or signals this ID again;
                        # normal containment and fresh admitted writer-lock
                        # acquisition are the existing recovery boundary.
                        self.domain.stopping=True
            if session:
                for index,error in enumerate(cleanup_errors):
                    session.record_failure(error,operation='CHILD_CLEANUP',secondary=failure is not None or index>0)
            if failure is None and cleanup_errors:failure=cleanup_errors.pop(0)
            if failure is not None:
                for error in cleanup_errors:
                    failure.add_note('Owned child cleanup also failed: '+repr(error))
        if session and failure is None:
            try:session.advance()
            except BaseException as error:
                failure=error
                session.record_failure(error,operation='CHILD_ADVANCE')
        if session:
            session.operation.update(state=getattr(failure,'code','FAILED') if failure else 'RETURNED',
                                     end_mono=time.monotonic(),launched=proc is not None,
                                     group_unresolved=group_unresolved or (proc is not None and proc.returncode is None))
        if failure is not None:raise failure
        return result


class CliTransport:
    production = True
    def __init__(self, domain, *, executable, cwd, server_url, executable_sha256,
                 auth_context,profile=None):
        domain.check()
        if domain.mode != 'LIVE_REVIEWED':
            raise GateClosed('Real CLI cannot attach to a test store')
        if not domain.admission.native:raise GateClosed('Real provider requires reviewed native applicability')
        from .scope import service_profile_args
        if auth_context!='service' and profile is not None:raise GateClosed('Task cannot select member authentication')
        profile_args=service_profile_args(profile,deployment=domain.deployment)
        if server_url != domain.deployment.value['endpoint']:
            raise Rejected('Server binding drift')
        executable = Path(executable)
        if not executable.is_absolute() or content_sha256(executable.read_bytes()) != executable_sha256:
            raise Rejected('CLI executable must be pinned')
        self.cwd = OwnedTree(Path(cwd))
        # The coordinator supplies its own private service cwd after the gate.
        # Never remove a task marker or strip inherited task credentials.
        if auth_context == 'service':
            if any(os.environ.get(x) for x in ('MULTICA_TASK_ID','MULTICA_AGENT_ID','MULTICA_TOKEN')):
                raise Rejected('Task authentication cannot become a persistent service credential')
            if (self.cwd.root / '.multica/daemon_task_context.json').exists():
                raise Rejected('Service cwd contains active task context')
        elif auth_context == 'task':
            if not os.environ.get('MULTICA_TASK_ID'):
                raise Rejected('Task execution requires supplied task context')
        else:
            raise Rejected('Unknown authentication context')
        self.actor=dict(domain.admission.config['actor'])
        if auth_context=='task' and self.actor!={'id':os.environ.get('MULTICA_AGENT_ID'),'type':'agent'}:
            raise Rejected('Authenticated task creator differs from admission')
        self.domain, self.child = domain, OwnedChild(domain)
        self.executable, self.executable_sha256 = executable, executable_sha256
        self.prefix = [str(executable),*profile_args,'--workspace-id',domain.deployment.binding('workspace'),'--server-url',server_url]
        if auth_context=='service':
            me, _ = self.call(['user','profile','get'])
            if not isinstance(me,dict) or self.actor!={'id':me.get('id'),'type':'member'}:
                raise Rejected('Authenticated service member differs from admission')

    def call(self, args):
        self.domain.check()
        if content_sha256(self.executable.read_bytes()) != self.executable_sha256:
            raise Rejected('Pinned CLI executable changed')
        self.cwd.path('.')
        mutation=(args[:2] in (['issue','create'],['issue','assign'],['issue','status'],['project','create']) or args[:3]==['project','resource','add'])
        if mutation and self.domain.read_only:self.domain.require_writer()
        rc, out, err = self.child.run(self.prefix + args + ['--output','json'], self.cwd.root,
                                     category='PROVIDER_EFFECT' if mutation else 'PROVIDER_READ')
        return decode_cli_result(rc,out,err)


def decode_cli_result(rc, out, err):
    if rc:
        raise Rejected(f'CLI returned {rc}; raw diagnostics withheld')
    return strict_json(out), err.decode('utf-8',errors='strict')


def issue_record(value, *, deployment):
    if not isinstance(value, dict):
        raise Rejected('Issue object required')
    names = {f.name for f in fields(IssueRecord)}
    required = names - {'creator_id','creator_type'}
    if not required <= set(value):
        raise Rejected('Incomplete issue response')
    result = IssueRecord(**{k:v for k,v in value.items() if k in names})
    remote_id(result.id, deployment=deployment)
    if result.workspace_id != deployment.binding('workspace'):
        raise Rejected('Workspace mismatch')
    remote_id(result.project_id, deployment=deployment)
    for value in (result.identifier,result.title,result.description,result.status,result.status_category):
        if not isinstance(value,str):
            raise Rejected('Invalid issue scalar')
    return result


class ScopedProvider:
    def __init__(self, domain, transport):
        domain.check()
        if getattr(transport,'production',True) and domain.mode != 'LIVE_REVIEWED':
            raise GateClosed('Test store cannot invoke real transport')
        self.domain, self.store, self.transport = domain, domain.store, transport

    def authenticated_actor(self):
        actor = self.transport.actor
        canonical_uuid(actor.get('id'))
        if actor.get('type') not in ('agent','member'):
            raise Rejected('Authenticated creator type required')
        return dict(actor)

    def execution_caused_by(self, run, intent):
        # Installed status CLI does not expose an operation correlation token.
        # Never invent causality from time/actor alone. An injected test adapter
        # can prove a fixture correlation; real unknown outcomes stay held until
        # a supported exact effect-attribution interface is available.
        verifier = getattr(self.transport, 'execution_caused_by', None)
        if self.domain.mode == 'TEST_ONLY' and verifier is not None:
            return verifier(run, intent)
        effect=self.store.effect(intent['request_id']+':execute')
        response=effect['response'] if effect else None
        # A successful response is acknowledgement of our foreground status call.
        # For response loss the CLI has no effect correlation and must hold.
        return (isinstance(response,dict) and response.get('id') == intent['issue_id']
                and response.get('status') == 'todo'
                and run.get('attribution',{}).get('source') == 'direct_human'
                and run.get('attribution',{}).get('evidence') ==
                    {'kind':'issue_assignment','ref_id':intent['issue_id']})

    def project(self, key, *, envelope=None):
        if envelope is None:
            self.domain.check()
        else:
            self.domain.check(envelope)
        row = self.store.project(key)
        remote_id(row['project_id'], deployment=self.domain.deployment)
        tree = OwnedTree(Path(row['data']['root']))
        if not self.domain.matches(tree.root,row['data']['root_identity']):
            raise Rejected('Registered project root replaced')
        return row

    _stock_project_entry = project

    def request(self, request_id):
        self.domain.check()
        row = self.store.request(request_id)
        project = self.project
        key = row['data']['project_key']
        envelope = row['data']['envelope']
        # The stock project entrance checks the full domain before its first
        # store or filesystem read. Bind the request envelope at that entrance.
        if getattr(project, '__func__', None) is ScopedProvider._stock_project_entry:
            project(key, envelope=envelope)
        else:
            # A custom project resolver still receives the original checked call.
            self.domain.check(envelope)
            project(key)
        if row['issue_id']:
            remote_id(row['issue_id'], deployment=self.domain.deployment)
        return row

    @contextmanager
    def dependency_context(self, session):
        scope=CURRENT.get()
        if (scope is None or scope.session is not session or scope.category!='DEPENDENCY' or
                session is not getattr(self.domain,'recovery_session',None)):
            raise Rejected('Routing dependency requires the actual Runner phase')
        if _DEPENDENCY_CALLER.get() is not None:raise Rejected('Nested dependency operation')
        token=_DEPENDENCY_CALLER.set((self,scope,session,{'seen':False,'fingerprint':None}))
        try:yield
        finally:_DEPENDENCY_CALLER.reset(token)

    def _routing_call(self,args):
        # This descriptor names an operation, not a successful authority check.
        purpose=('ROUTING_DEPENDENCY',tuple(args)) if _DEPENDENCY_CALLER.get() else None
        return self._call(args,routing=purpose)

    def _call(self, args, *, effect_key=None, routing=None):
        self.domain.check()
        control_guard=getattr(self.domain,'control_effect_guard',None)
        before=None
        if routing is not None:
            from . import maintenance_recovery as recovery
            caller=_DEPENDENCY_CALLER.get();scope=CURRENT.get()
            if (caller is None or caller[0] is not self or caller[1] is not scope or
                    scope.session is not caller[2] or scope.category!='DEPENDENCY' or
                    routing!=('ROUTING_DEPENDENCY',tuple(args)) or effect_key is not None):
                raise Rejected('Recovery routing descriptor/caller changed')
            before=recovery.dependency_read_check(self.domain,args)
            # Comparison evidence only: every call still reacquires all checks.
            traversal=caller[3]
            if traversal['seen'] and traversal['fingerprint']!=before:
                raise Rejected('Recovery routing evidence changed within traversal')
            traversal.update(seen=True,fingerprint=before)
        elif control_guard:control_guard()  # generic reads retain ordinary exclusion
        mutation=(args[:2] in (['issue','create'],['issue','assign'],['issue','status'],['project','create']) or args[:3]==['project','resource','add'])
        if not mutation and self.domain.stopping:raise HealthFailure('CANCELLED')
        try:
            if mutation:
                self.domain.require_writer()
                if self.domain.stopping:
                    from .workflow import DispatchStopped
                    raise DispatchStopped('Shutdown before provider effect')
                if self.domain.admission:
                    self.domain.admission.recheck()
                if self.domain.stopping:raise HealthFailure('CANCELLED')
                control_guard=getattr(self.domain,'control_effect_guard',None)
                if control_guard:control_guard()
                guard=getattr(self.domain,'effect_guard',None)
                if guard:guard()
            admission=getattr(self.domain,'control_dispatch',None)
            from .conversation import provider_scope
            with admission() if mutation and admission else nullcontext():
                self.store.check_effect_database()
                with provider_scope(self.domain,effect_key,args) if mutation else nullcontext():
                    response=self.transport.call(args)
        except HealthFailure as error:
            if mutation:
                from .conversation import record_nondispatch
                record_nondispatch(self.domain,effect_key,error)
            raise
        if routing is not None:
            # No fault lock spans transport. A callback can commit PREPARING;
            # after collection the original full contract is reacquired.
            if self.domain.stopping:raise HealthFailure('CANCELLED')
            after=recovery.dependency_read_check(self.domain,args)
            if after!=before:raise Rejected('Recovery dependency evidence changed across transport')
        return response

    @bounded
    def check_routing(self, project_key):
        # Standalone callers retain a fresh complete validation.
        self.project(project_key)
        self._check_common_routing()
        self._check_project_routing(project_key)

    @bounded
    def check_all_routing(self, project_keys):
        # Lexical to ONE traversal. No cached authority crosses calls/failures.
        self._check_common_routing()
        for key in project_keys:
            self._check_project_routing(key)

    def _check_common_routing(self):
        # These exact configuration reads contain no unrelated business bodies.
        squad, _ = self._routing_call(['squad','get',self.domain.deployment.binding('squad')])
        if squad.get('id') != self.domain.deployment.binding('squad') or squad.get('workspace_id') != self.domain.deployment.binding('workspace'):
            raise Rejected('Squad drift')
        if squad.get('leader_id') != self.domain.deployment.binding('lead'):
            raise Rejected('Mac leader drift')
        members, _ = self._routing_call(['squad','member','list',self.domain.deployment.binding('squad')])
        if not isinstance(members,list) or len(members) != 4 or {x.get('member_id') for x in members if x.get('member_type') == 'agent'} != {self.domain.deployment.binding('lead'),self.domain.deployment.binding('architect'),self.domain.deployment.binding('builder'),self.domain.deployment.binding('reviewer')}:
            raise Rejected('Mac roster drift or unsupported squad response')
        for agent_id in (self.domain.deployment.binding('lead'),self.domain.deployment.binding('architect'),self.domain.deployment.binding('builder'),self.domain.deployment.binding('reviewer')):
            agent, _ = self._routing_call(['agent','get',agent_id])
            if (agent.get('id'),agent.get('workspace_id'),agent.get('runtime_id')) != (agent_id,self.domain.deployment.binding('workspace'),self.domain.deployment.binding('runtime')):
                raise Rejected('Mac agent runtime drift')

    def _check_project_routing(self, project_key):
        row = self.project(project_key)
        resources, _ = self._routing_call(['project','resource','list',row['project_id']])
        if not isinstance(resources,list) or len(resources) != 1:
            raise Rejected('Expected exactly one admitted Mac resource')
        resource = resources[0]
        if resource.get('workspace_id') != self.domain.deployment.binding('workspace'):
            raise Rejected('Resource workspace drift')
        ref = resource.get('resource_ref',{})
        if (resource.get('id'),resource.get('project_id'),resource.get('type',resource.get('resource_type')),
            ref.get('local_path'),ref.get('daemon_id'),ref.get('execution_mode')) != (
                row['resource_id'],row['project_id'],'local_directory',row['data']['root'],self.domain.deployment.binding('daemon'),'in_place'):
            raise Rejected('Resource binding drift')

    def create_issue(self, request_id):
        row = self.request(request_id)
        data = row['data']
        project = self.project(data['project_key'])
        self._require_intent(request_id, 'create')
        raw = self.store.read_blob(data['description_sha256'])
        # Payload is always within the provider cwd. Service cwd is distinct from
        # a daemon-managed project root; the transport owns this private Tree.
        cwd_tree = self.transport.cwd
        relative = 'payload-' + data['description_sha256'] + '.md'
        cwd_tree.write(relative,raw)
        return self._call(['issue','create','--project',project['project_id'],'--status','backlog',
                          '--title',data['title'],'--description-file',str(cwd_tree.path(relative))],effect_key=request_id+':create')[0]

    def assign(self, request_id):
        row = self.request(request_id)
        self._require_intent(request_id, 'assign')
        if not row['issue_id']:
            raise Rejected('No admitted issue')
        return self._call(['issue','assign',row['issue_id'],'--to-id',self.domain.deployment.binding('squad'),'--no-start'],effect_key=request_id+':assign')[0]

    def get_issue(self, request_id):
        row = self.request(request_id)
        if not row['issue_id']:
            raise Rejected('No admitted issue')
        result = issue_record(self._call(['issue','get',row['issue_id']])[0], deployment=self.domain.deployment)
        if result.id != row['issue_id'] or result.project_id != self.project(row['data']['project_key'])['project_id']:
            raise Rejected('Readback changed issue/project')
        if {'id':result.creator_id,'type':result.creator_type}!=row['data']['creator']:
            raise Rejected('Tracked issue creator drift')
        return result

    def runs(self, request_id):
        row = self.request(request_id)
        if not row['issue_id']:
            raise Rejected('No admitted issue')
        rows, err = self._call(['issue','runs',row['issue_id']])
        if not isinstance(rows,list) or err.strip():
            raise Rejected('Run inventory completeness unavailable')
        seen = set()
        for item in rows:
            canonical_uuid(item.get('id'))
            if item['id'] in seen or item.get('issue_id') != row['issue_id']:
                raise Rejected('Run inventory identity mismatch')
            if self.domain.admission and self.domain.admission.native and (
                item.get('agent_id') not in (self.domain.deployment.binding('lead'),self.domain.deployment.binding('architect'),self.domain.deployment.binding('builder'),self.domain.deployment.binding('reviewer')) or item.get('runtime_id')!=self.domain.deployment.binding('runtime')):
                raise Rejected('Concrete non-approved executor/runtime conflict')
            seen.add(item['id'])
        return rows

    @bounded
    def enumerate_issues(self, project_key):
        project = self.project(project_key)
        def scan():
            rows, seen, offset = [], set(), 0
            for _ in range(100):
                page, err = self._call(['issue','list','--project',project['project_id'],
                                       '--limit','100','--offset',str(offset),'--sort','created_at','--direction','asc'])
                if not isinstance(page,dict) or not isinstance(page.get('issues'),list) or err.strip():
                    raise Rejected('Incomplete/unsupported issue page')
                batch = page['issues']
                if type(page.get('has_more')) is not bool:
                    raise Rejected('Missing pagination evidence')
                if not batch:
                    if page['has_more']:
                        raise Rejected('Empty nonterminal page')
                    return rows
                for item in batch:
                    record = issue_record(item, deployment=self.domain.deployment)
                    if record.project_id != project['project_id'] or record.id in seen:
                        raise Rejected('Cross-project or repeated page')
                    seen.add(record.id)
                    rows.append(asdict(record))
                offset += len(batch)
            raise Rejected('Issue page bound exceeded')
        first, second = scan(), scan()
        if first != second:
            raise Rejected('Issue inventory changed during reconciliation')
        return [issue_record(x, deployment=self.domain.deployment) for x in first]

    @bounded
    def comments(self, request_id):
        row = self.request(request_id)
        if not row['issue_id']:
            raise Rejected('No admitted issue')
        def scan():
            result, seen, cursors, cursor = [], set(), set(), []
            for _ in range(100):
                page, err = self._call(['issue','comment','list',row['issue_id'],'--recent','20','--full'] + cursor)
                if not isinstance(page,list):
                    raise Rejected('Comment list required')
                for value in page:
                    if value.get('content_truncated') or value.get('folded_reply_count',0) or value.get('omitted_reply_count',0):
                        raise Rejected('Folded/truncated comment')
                    if value.get('id') in seen or value.get('issue_id') != row['issue_id']:
                        raise Rejected('Duplicate/cross-issue comment')
                    canonical_uuid(value.get('id'))
                    seen.add(value['id'])
                    try:
                        result.append(CommentRecord(**{f.name:value[f.name] for f in fields(CommentRecord)}))
                    except KeyError as exc:
                        raise Rejected('Incomplete comment') from exc
                # CLI pagination headers are emitted as paired stderr notices.
                lines = [x.strip() for x in err.splitlines() if x.strip()]
                if not lines:
                    return result
                match = re.fullmatch(r'Next thread cursor: --before ([0-9TZ:+.\-]+) --before-id ([0-9a-f-]+)', lines[0]) if len(lines) == 1 else None
                if not match:
                    raise Rejected('Unsupported/incomplete comment cursor; no completeness claim')
                before, before_id = match.groups()
                if (before,before_id) in cursors:
                    raise Rejected('Repeated comment cursor')
                canonical_uuid(before_id)
                cursors.add((before,before_id))
                cursor = ['--before',before,'--before-id',before_id]
            raise Rejected('Comment page bound exceeded')
        first, second = scan(), scan()
        if first != second:
            raise Rejected('Comment inventory drift')
        return CompleteCommentInventory(tuple(first),True,'Two identical full, cursor-complete issue-scoped traversals')

    def list_projects_complete(self):
        raise UnsupportedLookup('Installed project list has no scope-preserving selector; no call made')

    def create_project(self, *args, **kwargs):
        # Pre-create deduplication is mandatory, so no effect while unsupported.
        self.list_projects_complete()

    def _release_once(self, request_id):
        row = self.request(request_id)
        self._require_intent(request_id, 'execute')
        if not row['issue_id']:
            raise Rejected('No admitted issue')
        return self._call(['issue','status',row['issue_id'],'todo'],effect_key=request_id+':execute')[0]

    def _require_intent(self, request_id, kind):
        if self.domain.stopping:
            from .workflow import DispatchStopped
            raise DispatchStopped('No new effect after shutdown')
        effect = self.store.effect(request_id + ':' + kind)
        if not effect or effect['kind'] != kind or effect['disposition'] != 'OUTCOME_UNKNOWN' or effect['response'] is not None:
            raise Rejected('Fresh persisted intent required')

    @bounded
    def lookup_project_reservation(self, project_key):
        self.domain.check()
        row=self.store.project(project_key)
        if not self.domain.admission or not self.domain.admission.native:
            raise UnsupportedLookup('Workspace summaries require the explicit native amendment')
        if row['project_id']:raise Rejected('Summary discovery is only for pending reservations')
        from .domain import path_key
        expected=row['data']['remote_description'];title=row['data']['remote_title']
        effect=self.store.effect(project_key+':project')
        def scan():
            values,err=self._call(['project','list'])
            if not isinstance(values,list) or err.strip():raise Rejected('Incomplete/unsupported project summary inventory')
            minimal=[];matches=[];seen=set()
            for value in values:
                if not isinstance(value,dict):raise Rejected('Malformed project summary')
                pid=canonical_uuid(value.get('id'))
                if pid in seen or value.get('workspace_id')!=self.domain.deployment.binding('workspace'):raise Rejected('Duplicate/foreign project summary')
                seen.add(pid)
                if not all(isinstance(value.get(k),str) for k in ('title','status')):raise Rejected('Incomplete project summary')
                description=value.get('description') or ''
                if not isinstance(description,str):raise Rejected('Malformed summary marker')
                creator={k:value.get(k) for k in ('creator_id','creator_type')}
                marker_match=('request_id='+project_key) in description
                if creator['creator_id'] is not None and not (effect and marker_match):canonical_uuid(creator['creator_id'])
                collision=path_key(value['title'])==path_key(title)
                record={'id':pid,'title':value['title'],'status':value['status'],**creator,
                        'reservation_match':marker_match,'collision':collision}
                if marker_match or collision:
                    record['description_sha256']=content_sha256(description.encode())
                    match={**record,'workspace_id':self.domain.deployment.binding('workspace'),'description':description}
                    # Check each exposed reservation observation before another
                    # inventory or GET can omit its contradictory provenance.
                    if effect and marker_match:
                        self.validate_created_project(project_key,match,source='matching_summary',require_response=False)
                    matches.append(match)
                minimal.append(record)
            return sorted(minimal,key=lambda x:x['id']),sorted(matches,key=lambda x:x['id'])
        first,matches=scan();second,again=scan()
        if first!=second or matches!=again:raise Rejected('Project summary inventory changed')
        with self.store.db:
            self.store.event('PROJECT_SUMMARY_CHECK',project_key,{'at':now(),'contract':'complete-array-v1',
                'count':len(first),'matches':len(matches),'matching_ids':[x['id'] for x in matches],'complete':True})
        if effect and len(matches)==1:
            match=matches[0]
            if not match['reservation_match'] or match['title']!=title or match['description']!=expected:
                raise Rejected('Project reservation/title conflict')
            # Only this unique exact reservation is eligible for detail readback.
            with self.store.db:self.store.event('PROJECT_MATCH_OBSERVED',project_key,{'id':match['id']})
            value=self._call(['project','get',match['id']])[0]
            self.validate_created_project(project_key,value,source='reconciliation_get',require_response=False,expected_id=match['id'])
            return [value]
        return matches

    def validate_created_project(self, project_key, value, *, source='saved_response',require_response=True,expected_id=None):
        """Persist one provenance decision, including conflicts, before effects.

        Summary, saved response and exact GET use the same intent-bound rule.
        QUARANTINED is durable even if later reads omit the conflicting fields.
        Only the matching project's minimal observation is retained.
        """
        self.domain.check()
        effect=self.store.effect(project_key+':project')
        if effect and effect['disposition']=='QUARANTINED':raise Rejected('Project provenance is quarantined')
        observed={k:value[k] for k in ('id','workspace_id','title','description','creator_id','creator_type') if k in value}
        try:
            verified=self._project_provenance(project_key,value,require_response=require_response,expected_id=expected_id)
        except Rejected as error:
            with self.store.db:
                self.store.event('PROJECT_PROVENANCE_OBSERVED',project_key,{'source':source,'value':observed,'accepted':False,'reason':str(error)})
                if effect:self.store.disposition(project_key+':project','QUARANTINED',{'reason':str(error),'source':source,'observed_id':value.get('id')})
            raise
        with self.store.db:
            self.store.event('PROJECT_PROVENANCE_OBSERVED',project_key,{'source':source,'value':observed,'accepted':True})
        return verified

    def _project_provenance(self, project_key, value, *, require_response,expected_id):
        row=self.store.project(project_key);effect=self.store.effect(project_key+':project')
        if not effect:raise Rejected('Project provenance needs recorded creation intent')
        remote_id(value.get('id'), deployment=self.domain.deployment)
        if expected_id is not None and value['id']!=expected_id:raise Rejected('Project readback changed observed ID')
        if (value.get('workspace_id'),value.get('title'),value.get('description'))!=(self.domain.deployment.binding('workspace'),row['data']['remote_title'],row['data']['remote_description']):
            raise Rejected('Project response does not bind reservation')
        expected=effect['target'].get('creator')
        target=effect['target'];registration=row['data'].get('promotion') or row['data'].get('registration')
        if (not expected or target.get('envelope')!=self.domain.envelope or
            target.get('project_key')!=project_key or target.get('root')!=row['data']['root'] or
            target.get('promotion')!=registration or not target.get('intent_at') or
            target.get('description_sha256')!=content_sha256(row['data']['remote_description'].encode())):
            raise Rejected('Project original intent does not bind reservation')
        saved=effect['response']
        if (require_response and not saved) or (saved and saved.get('id')!=value['id']):raise Rejected('Project differs from saved response identity')
        for field,actor_field in (('creator_id','id'),('creator_type','type')):
            if value.get(field) is not None and value[field]!=expected[actor_field]:
                raise Rejected('Project exposed creator differs')
        # The observed native API omits project creator fields. The authorized
        # association path binds the durable submitter/intent, full marker/body
        # and saved response ID. It does not assert server-reported authorship.
        result={k:value[k] for k in ('id','workspace_id','title','description','creator_id','creator_type') if k in value}
        result['provenance']={'basis':'original-intent-and-exact-association-marker',
            'submitter':expected,'intent_at':target['intent_at'],
            'server_creator_exposed':value.get('creator_id') is not None}
        return result

    def create_reserved_project(self, project_key):
        self.domain.check()
        row = self.store.project(project_key)
        effect = self.store.effect(project_key + ':project')
        if not effect or effect['disposition'] != 'OUTCOME_UNKNOWN' or effect['response'] is not None:
            raise Rejected('Fresh project intent required')
        return self._call(['project','create','--title',row['data']['remote_title'],
                          '--description',row['data']['remote_description']],effect_key=project_key+':project')[0]

    def get_reserved_project(self, project_key):
        row = self.project(project_key)
        native_effect=self.domain.admission and self.domain.admission.native and self.store.effect(project_key+':project')
        if native_effect:
            self.validate_created_project(project_key,native_effect['response'] or {},source='saved_response',expected_id=row['project_id'])
        value, _ = self._call(['project','get',row['project_id']])
        if native_effect:
            self.validate_created_project(project_key,value,source='registered_get',expected_id=row['project_id'])
        if value.get('id') != row['project_id'] or value.get('workspace_id') != self.domain.deployment.binding('workspace'):
            raise Rejected('Project readback drift')
        return value

    def resources(self, project_key):
        row = self.project(project_key)
        first, err = self._call(['project','resource','list',row['project_id']])
        second, err2 = self._call(['project','resource','list',row['project_id']])
        if first != second or err.strip() or err2.strip() or not isinstance(first,list):
            raise Rejected('Resource inventory incomplete or drifting')
        seen=set()
        for item in first:
            remote_id(item.get('id'), deployment=self.domain.deployment)
            if item['id'] in seen or item.get('project_id') != row['project_id'] or item.get('workspace_id') != self.domain.deployment.binding('workspace'):
                raise Rejected('Resource inventory binding mismatch')
            seen.add(item['id'])
        return first

    def add_resource(self, project_key):
        row = self.project(project_key)
        effect = self.store.effect(project_key + ':resource')
        if not effect or effect['disposition'] != 'OUTCOME_UNKNOWN' or effect['response'] is not None:
            raise Rejected('Fresh resource intent required')
        if self.domain.admission and self.domain.admission.native:
            self.get_reserved_project(project_key)
        return self._call(['project','resource','add',row['project_id'],'--type','local_directory',
            '--local-path',row['data']['root'],'--daemon-id',self.domain.deployment.binding('daemon'),'--execution-mode','in_place'],effect_key=project_key+':resource')[0]
