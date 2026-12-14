"""Optional exact-ID setup. No login, credential access, business objects or services.

The public CLI has no model catalog: configured values are reported as observations,
not proof of availability. Reuse preserves settings; setup changes only four selected
existing role agents after a digest-bound decision and fresh identity readback.
"""
from pathlib import Path
import os
import re
import shutil
from .local import Tree, Rejected, canonical_uuid, strict_json
from .protocol.rendering import canonical_json_bytes, content_sha256
from .scope import task_context
from .provider import OwnedChild

SETTING_KEYS = ('model', 'thinking_level', 'service_tier', 'max_concurrent_tasks')
ROLES = ('leader', 'architect', 'builder', 'reviewer')


def digest(value): return content_sha256(canonical_json_bytes(value))


def codex_version(path):
    """Explicit executable only: no PATH search, profile, login or installation.

    Keep the opened object through bounded child cleanup and verify namespace,
    metadata and bytes afterward. Diagnostics are fingerprinted, not reflected
    into the UI as arbitrary private text. A warning does not erase a valid version.
    """
    import hashlib,stat
    from .domain import checked_path
    from .health import HealthFailure
    result={'tool':'Codex CLI','state':'NOT_INSPECTED','version':None,'account_lookup':False,'installation':False,'timeout_seconds':8}
    path=Path(path)
    if not path.is_absolute():return {**result,'state':'REJECTED_INPUT'}
    try:
        path=checked_path(path,exists=False)
    except FileNotFoundError:return {**result,'state':'MISSING'}
    except (Rejected,OSError):return {**result,'state':'REJECTED_INPUT'}
    if not path.exists():return {**result,'state':'MISSING'}
    if path.name!='codex' or not os.access(path,os.X_OK):return {**result,'state':'REJECTED_INPUT'}
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        opened=os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_uid!=os.getuid() or opened.st_nlink!=1:return {**result,'state':'REJECTED_INPUT'}
        def signature(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        def file_hash():
            os.lseek(fd,0,os.SEEK_SET);h=hashlib.sha256()
            while raw:=os.read(fd,1048576):h.update(raw)
            return h.hexdigest()
        pinned=file_hash()
        def check():
            if checked_path(path)!=path or signature(os.stat(path,follow_symlinks=False))!=signature(opened) or signature(os.fstat(fd))!=signature(opened) or file_hash()!=pinned:raise Rejected('Selected Codex executable changed')
        check()
        try:rc,out,err=OwnedChild().run([str(path),'--version'],path.parent,timeout=8,output_limit=8192)
        except HealthFailure as error:
            check();return {**result,'state':'INTERRUPTED','reason':error.code,'executable_sha256':pinned}
        check();result.update(executable=str(path),executable_sha256=pinned,exit_code=rc,warning_bytes=len(err),warning_sha256=content_sha256(err),warning='PATH_WARNING' if b'PATH' in err else 'STDERR_PRESENT' if err else None)
        if rc:return {**result,'state':'EXIT_NONZERO'}
        try:text=out.decode('utf-8',errors='strict').strip()
        except UnicodeDecodeError:return {**result,'state':'MALFORMED'}
        match=re.fullmatch(r'codex-cli ([0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?)',text)
        if not match:return {**result,'state':'MALFORMED'}
        return {**result,'state':'AVAILABLE_WITH_WARNING' if err else 'AVAILABLE','version':match.group(1)}
    finally:os.close(fd)


class CLI:
    def __init__(self, path=None, profile=None, workspace_id=None):
        self.path = Path(path or shutil.which('multica') or '/missing/multica')
        if not self.path.is_absolute() or self.path.is_symlink() or not self.path.is_file() or not os.access(self.path, os.X_OK):
            raise Rejected('Select the installed Multica executable')
        if profile and task_context(): raise Rejected('Task context cannot load member profile')
        if profile and not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}', profile): raise Rejected('Invalid explicit profile reference')
        self.profile = profile
        self.workspace_id = canonical_uuid(workspace_id) if workspace_id else None
        self.sha = content_sha256(self.path.read_bytes())

    def version(self):
        if content_sha256(self.path.read_bytes()) != self.sha: raise Rejected('CLI changed')
        rc,out,err=OwnedChild().run([str(self.path),'--version'],Path.cwd(),timeout=8,output_limit=8192)
        text=out.decode('utf-8',errors='strict').strip()
        if rc or err.strip() or len(text)>200:raise Rejected('Version unavailable')
        match=re.search(r'\b[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?\b',text)
        if not match:raise Rejected('Unsupported version response')
        return match.group(0)

    def call(self, args):
        # Local discovery is deliberately unscoped. Every remote call carries an
        # exact daemon-discovered workspace; inherited/default workspace is ignored.
        if args == ['daemon', 'status']: return self._transport(args)
        binding = bind_workspace(self)
        value = self._transport(args, binding['workspace_id'])
        if args[:2] in (['squad','list'], ['agent','list'], ['runtime','list']):
            scoped_rows(value, binding['workspace_id'])
        elif args[:2] in (['squad','get'], ['agent','get'], ['runtime','get']):
            scoped_object(value, binding['workspace_id'])
        return value

    def _transport(self, args, workspace_id=None):
        if content_sha256(self.path.read_bytes()) != self.sha: raise Rejected('CLI changed')
        prefix = [str(self.path)] + (['--profile', self.profile] if self.profile else [])
        if workspace_id: prefix += ['--workspace-id', workspace_id]
        rc, out, err = OwnedChild().run(prefix + args + ['--output', 'json'], Path.cwd(), timeout=8, output_limit=1_048_576)
        if rc or err.strip(): raise TransportUnavailable('CLI dependency unavailable; diagnostics withheld')
        return strict_json(out)


def rows(value):
    if not isinstance(value, list) or len(value) > 1000: raise Rejected('Complete bounded inventory required')
    ids = [canonical_uuid(row.get('id')) for row in value]
    if len(ids) != len(set(ids)): raise Rejected('Duplicate identity')
    return value


class TransportUnavailable(Rejected):
    pass


class WorkspaceUnavailable(Rejected):
    def __init__(self, state, workspaces=()):
        super().__init__(state)
        self.state, self.workspaces = state, list(workspaces)


def workspace_inventory(cli):
    daemon = cli.call(['daemon','status'])
    if not isinstance(daemon,dict) or daemon.get('os')!='darwin' or daemon.get('status')!='running':
        raise WorkspaceUnavailable('LOCAL_DAEMON_UNAVAILABLE')
    workspaces=daemon.get('workspaces')
    if not isinstance(workspaces,list) or len(workspaces)>100:
        raise WorkspaceUnavailable('INVALID_LOCAL_BINDINGS')
    result={}; seen=set()
    for workspace in workspaces:
        wid=canonical_uuid(workspace.get('id')); runtimes=workspace.get('runtimes')
        if wid in result or not isinstance(runtimes,list) or len(runtimes)>100:
            raise WorkspaceUnavailable('INVALID_LOCAL_BINDINGS')
        ids=[canonical_uuid(r) for r in runtimes]
        if len(set(ids))!=len(ids) or seen.intersection(ids):
            raise WorkspaceUnavailable('INVALID_LOCAL_BINDINGS')
        seen.update(ids);result[wid]=sorted(ids)
    return daemon, result


def bind_workspace(cli, inventory=None):
    _, inventory = workspace_inventory(cli) if inventory is None else inventory
    available=[{'id':k,'runtime_ids':v} for k,v in sorted(inventory.items()) if v]
    chosen=getattr(cli,'workspace_id',None)
    if chosen is None:
        if not available: raise WorkspaceUnavailable('NO_LOCAL_WORKSPACE', available)
        if len(available)!=1: raise WorkspaceUnavailable('SELECTION_REQUIRED', available)
        chosen=available[0]['id']
    if chosen not in inventory or not inventory[chosen]:
        raise WorkspaceUnavailable('FOREIGN_OR_STALE_WORKSPACE', available)
    binding={'workspace_id':chosen,'runtime_ids':inventory[chosen]}
    previous=getattr(cli,'_workspace_binding',None)
    if previous is not None and previous!=binding:
        raise WorkspaceUnavailable('LOCAL_BINDING_CHANGED', available)
    cli.workspace_id=chosen
    cli._workspace_binding=binding
    return binding


def local_runtimes(cli):
    binding=bind_workspace(cli)
    return {r:binding['workspace_id'] for r in binding['runtime_ids']}


def scoped_object(value, workspace):
    if not isinstance(value,dict) or value.get('workspace_id')!=workspace:
        raise Rejected('Foreign or missing workspace identity')
    return value


def scoped_rows(value, workspace):
    return [scoped_object(row,workspace) for row in rows(value)]


def discover(cli):
    result = {'schema': 2, 'mutation': False, 'authentication': 'NOT_CHECKED',
              'profile': cli.profile, 'cli_sha256': cli.sha, 'cli_version':'UNAVAILABLE','daemon_version':'UNAVAILABLE',
              'workspace_state':'UNAVAILABLE','workspaces':[], 'workspace_id':None,
              'runtime_profiles':'UNAVAILABLE','inventory_state':'NOT_CHECKED','squads': [], 'runtimes': [],
              'model_catalog': 'UNAVAILABLE: CLI exposes configured values, not a model capability catalog',
              'frontends': {'Codex Local': 'FILE_HANDOFF', 'Chat': 'UNVERIFIED_LOCAL_FILE_FALLBACK',
                            'Work Local': 'UNVERIFIED_LOCAL_FILE_FALLBACK', 'Work Cloud': 'UNVERIFIED_LOCAL_FILE_FALLBACK',
                            'dots': 'UNVERIFIED_LOCAL_FILE_FALLBACK'}}
    try: result['cli_version']=cli.version() if hasattr(cli,'version') else 'UNAVAILABLE'
    except (Rejected,OSError,ValueError): pass
    try:
        inventory=workspace_inventory(cli)
        result['daemon_version']=inventory[0].get('cli_version',inventory[0].get('version','UNAVAILABLE'))
        result['workspaces']=[{'id':k,'runtime_ids':v} for k,v in sorted(inventory[1].items()) if v]
        binding=bind_workspace(cli,inventory)
        result.update(workspace_state='SELECTED',workspace_id=binding['workspace_id'])
    except WorkspaceUnavailable as error:
        result.update(workspace_state=error.state)
        return result
    except (Rejected,OSError,ValueError):
        result['workspace_state']='LOCAL_DISCOVERY_UNAVAILABLE'
        return result
    try:
        squads = scoped_rows(cli.call(['squad', 'list']),binding['workspace_id'])
        runtimes = scoped_rows(cli.call(['runtime', 'list']),binding['workspace_id'])
        runtimes=[r for r in runtimes if r['id'] in binding['runtime_ids']]
        result['squads'] = [{k: x.get(k) for k in ('id', 'name','workspace_id')} for x in squads]
        result['runtimes'] = [{k: x.get(k) for k in ('id', 'name', 'status','workspace_id')} for x in runtimes]
        result['authentication'] = 'TASK_READ_ONLY' if task_context() else 'CONFIGURED_CLI_READ_SUCCEEDED'
        result['inventory_state']='AVAILABLE'
    except TransportUnavailable:
        # A transport failure alone cannot distinguish credentials, permission,
        # server availability or scope. Never tell a signed-in user to log in.
        result['authentication']='UNVERIFIED_TRANSPORT_FAILURE'
        result['inventory_state']='UNAVAILABLE'
    except (Rejected,OSError,ValueError):result['inventory_state']='REJECTED_OR_UNAVAILABLE'
    try:
        profiles=rows(cli.call(['runtime','profile','list']))
        result['runtime_profiles']=[{k:x.get(k) for k in ('id','name')} for x in profiles]
    except (Rejected,OSError,ValueError):pass
    return result


def selected(cli, squad):
    canonical_uuid(squad)
    local=local_runtimes(cli)
    actual = cli.call(['squad', 'get', squad])
    scoped_object(actual,bind_workspace(cli)['workspace_id'])
    if actual.get('id') != squad: raise Rejected('Squad identity differs')
    members = rows(cli.call(['squad', 'member', 'list', squad]))
    if len(members) != 4: raise Rejected('Select an exact four-role squad; no inferred membership')
    agents = []
    for member in members:
        role = str(member.get('role', '')).lower()
        if member.get('squad_id') != squad or member.get('member_type') != 'agent' or role not in ROLES:
            raise Rejected('Exact role membership required')
        ident = canonical_uuid(member.get('member_id'))
        a = cli.call(['agent', 'get', ident])
        if a.get('id') != ident or a.get('archived_at') or a.get('workspace_id') != actual.get('workspace_id'):
            raise Rejected('Selected agent identity differs')
        if local.get(a.get('runtime_id'))!=actual.get('workspace_id'):raise Rejected('Selected role is outside this local Mac runtime/workspace')
        agents.append({'id': ident, 'role': role, 'name': a.get('name'), 'runtime_id': a.get('runtime_id'),
                       'settings': {k: a.get(k) for k in SETTING_KEYS}})
    if set(x['role'] for x in agents) != set(ROLES) or len({x['id'] for x in agents}) != 4:
        raise Rejected('Four distinct roles required')
    return {'squad_id': squad, 'workspace_id': canonical_uuid(actual.get('workspace_id')), 'agents': sorted(agents, key=lambda x: x['role'])}


def propose(cli, squad, mode):
    if mode not in ('reuse', 'recommended'): raise Rejected('Unsupported setup mode')
    before = selected(cli, squad)
    return proposal_for(cli, before, mode)


def proposal_for(cli, before, mode):
    if mode not in ("reuse", "recommended"): raise Rejected("Unsupported setup mode")
    # Reuse each discovered runtime/model. No guessed model or cross-runtime migration.
    changes = []
    for a in before['agents']:
        desired = dict(a['settings'])
        if mode == 'recommended': desired['max_concurrent_tasks'] = 1
        if desired != a['settings']:
            changes.append({'agent_id': a['id'], 'before': a['settings'], 'after': desired})
    value = {'schema': 3, 'scope': bind_workspace(cli), 'mode': mode, 'cli_sha256': cli.sha, 'profile': cli.profile,
             'selected': before, 'changes': changes, 'business_authority': False,
             'model_policy': 'Preserve observed model/effort/tier; unsupported catalog prevents guessing availability.'}
    return {'proposal': value, 'sha256': digest(value)}


def apply(cli, value, confirmed, journal):
    if value.get('schema')==4: return apply_creation(cli,value,confirmed,journal)
    if value.get('schema')!=3: raise Rejected('Legacy unscoped setup intent: preserve and reconcile the original operation; no automatic apply')
    if task_context(): raise Rejected('Task context cannot apply member setup')
    if confirmed != digest(value) or value.get('cli_sha256') != cli.sha or value.get('profile') != cli.profile:
        raise Rejected('Reviewed setup binding differs')
    if proposal_for(cli, value['selected'], value['mode'])['proposal'] != value:
        raise Rejected('Unsupported setup diff')
    # Reconstruct the complete proposal, preventing a caller from widening mutable fields.
    tree = Tree(Path(journal)); key = digest(value)
    with tree.lock('.ai/setup-decisions/.writer.lock'):
        prefix = '.ai/setup-decisions/' + key
        current = selected(cli, value['selected']['squad_id'])
        intended = {c['agent_id']: c for c in value['changes']}
        if tree.path(prefix + '/intent.json').exists():
            if strict_json(tree.read(prefix + '/intent.json')) != value: raise Rejected('Setup identity changed')
            # Reentry is read-only reconciliation. No possible write is ever repeated.
            if {k:v for k,v in current.items() if k!='agents'} != {k:v for k,v in value['selected'].items() if k!='agents'}: raise Rejected('Setup scope changed')
            for a in current['agents']:
                old = next(x for x in value['selected']['agents'] if x['id'] == a['id'])
                expected = {**old, 'settings': intended.get(a['id'], {}).get('after', old['settings'])}
                if a != expected: raise Rejected('OUTCOME_UNKNOWN: setup intent exists; preserve and reconcile explicitly')
            return {'state': 'RECONCILED', 'sha256': key, 'business_effects': 0}
        if propose(cli, value['selected']['squad_id'], value['mode'])['proposal'] != value or current != value['selected']:
            raise Rejected('Setup changed after review')
        tree.write(prefix + '/intent.json', canonical_json_bytes(value))
        for change in value['changes']:
            if bind_workspace(cli)!=value['scope']:raise Rejected('Setup scope changed')
            cli.call(['agent', 'update', change['agent_id'], '--max-concurrent-tasks', '1'])
        # An error/interrupt after intent remains unknown; retry only reads.
        after = selected(cli, value['selected']['squad_id'])
        for a in after['agents']:
            old = next(x for x in current['agents'] if x['id'] == a['id'])
            if a != {**old, 'settings': intended.get(a['id'], {}).get('after', old['settings'])}:
                raise Rejected('OUTCOME_UNKNOWN: readback differs')
        result = {'state': 'CONFIRMED', 'sha256': key, 'business_effects': 0}
        tree.write(prefix + '/result.json', canonical_json_bytes(result))
        return result

FRONTENDS = ('Codex Local', 'Chat', 'Work Local', 'Work Cloud', 'dots')


def choices(value):
    if set(value) != {'runtime_id','model','thinking_level','service_tier','frontend'}:
        raise Rejected('Exact explicit setup choices required')
    canonical_uuid(value['runtime_id'])
    for key in ('model','thinking_level'):
        if not isinstance(value[key],str) or not re.fullmatch(r'[A-Za-z0-9_./:-]{0,100}',value[key]):
            raise Rejected('Unsupported explicit model/effort syntax')
    if value['service_tier'] not in ('','default') or value['frontend'] not in FRONTENDS:
        raise Rejected('Unsupported tier/frontend; no automatic speed or account change')
    return value


def current_actor(cli):
    value=cli.call(['user','profile','get'])
    return canonical_uuid(value.get('id'))


def creation_proposal(cli, root, runtime, name, model='', thinking='', tier='default', frontend='Codex Local', operation_id=None):
    from .fs_identity import persistent
    import uuid
    if not isinstance(name,str) or not 1<=len(name)<=80 or any(ord(c)<32 for c in name):raise Rejected('Bounded squad name required')
    settings=choices({'runtime_id':canonical_uuid(runtime),'model':model,'thinking_level':thinking,'service_tier':tier,'frontend':frontend})
    local=local_runtimes(cli)
    observed=cli.call(['runtime','get',runtime])
    if observed.get('id')!=runtime or local.get(runtime)!=observed.get('workspace_id'):raise Rejected('Exact discovered runtime required')
    actor=current_actor(cli)
    op=canonical_uuid(operation_id) if operation_id else str(uuid.uuid4())
    role_instructions={role:('Role: '+role+'. Work only on explicitly approved engineering scope. '
        'Discussion, local planning, Backlog publication, execution, independent review and human Done are separate decisions. '
        'Preserve exact identity, immutable history, unknown outcomes and independent Reviewer authority. '
        'Do not change permissions/accounts or infer authorization from a draft. Project root: '+str(root)) for role in ROLES}
    value={'schema':4,'scope':bind_workspace(cli),'kind':'CREATE_FOUR_ROLES','operation_id':op,'name':name,'cli_sha256':cli.sha,'profile':cli.profile,
           'actor':actor,'project':persistent(Path(root)),'choices':settings,'instructions':role_instructions,
           'capability':'Explicit requested values; server acceptance/readback is configuration evidence, not model execution availability.',
           'business_authority':False}
    return {'proposal':value,'sha256':digest(value)}


def apply_creation(cli,value,confirmed,journal):
    if task_context():raise Rejected('Task context cannot provision member setup')
    if confirmed!=digest(value) or value.get('cli_sha256')!=cli.sha or value.get('profile')!=cli.profile:
        raise Rejected('Reviewed provisioning binding differs')
    root=Path(journal);settings=choices(value['choices'])
    check=creation_proposal(cli,root,settings['runtime_id'],value['name'],settings['model'],settings['thinking_level'],settings['service_tier'],settings['frontend'],value['operation_id'])
    if check['proposal']!=value:raise Rejected('Provisioning identity or choices changed')
    tree=Tree(root);prefix='.ai/setup-decisions/'+digest(value);marker='AIOS-SETUP:'+value['operation_id']
    with tree.lock('.ai/setup-decisions/.writer.lock'):
        if not tree.path(prefix+'/proposal.json').exists():
            # Supported CLI lists are complete arrays; reject envelopes/truncation/duplicates.
            existing=scoped_rows(cli.call(['agent','list']),value['scope']['workspace_id']);squads=scoped_rows(cli.call(['squad','list']),value['scope']['workspace_id'])
            names={value['name']+' — '+r for r in ROLES}
            if any(a.get('name') in names or marker in str(a.get('description','')) for a in existing) or any(s.get('name')==value['name'] or marker in str(s.get('description','')) for s in squads):
                raise Rejected('Existing name/intent collision; explicitly reuse instead')
            tree.write(prefix+'/proposal.json',canonical_json_bytes(value))
        elif strict_json(tree.read(prefix+'/proposal.json'))!=value:raise Rejected('Provisioning history changed')
        def step(key,args,readback):
            if bind_workspace(cli)!=value['scope']:raise Rejected('Provisioning scope changed')
            base=prefix+'/'+key
            if tree.path(base+'-response.json').exists():
                response=strict_json(tree.read(base+'-response.json'));return readback(response)
            if tree.path(base+'-intent.json').exists():
                raise Rejected('OUTCOME_UNKNOWN: '+key+' may have applied; exact current readback/receipt required, no automatic repeat')
            if current_actor(cli)!=value['actor']:raise Rejected('Configured actor changed')
            tree.write(base+'-intent.json',canonical_json_bytes({'args':args,'actor':value['actor'],'scope':value['scope']}))
            response=cli.call(args)
            tree.write(base+'-response.json',canonical_json_bytes({"id":response.get("id")}))
            return readback(response)
        agents={}
        for role in ROLES:
            name=value['name']+' — '+role
            args=['agent','create','--name',name,'--description',marker,'--runtime-id',settings['runtime_id'],
                  '--instructions',value['instructions'][role],'--permission-mode','private','--max-concurrent-tasks','1',
                  '--model',settings['model'],'--thinking-level',settings['thinking_level'],'--service-tier',settings['service_tier']]
            def read_agent(response,role=role,name=name):
                ident=canonical_uuid(response.get('id'));a=cli.call(['agent','get',ident])
                expected={'workspace_id':value['scope']['workspace_id'],'id':ident,'name':name,'description':marker,'runtime_id':settings['runtime_id'],
                          'owner_id':value['actor'],'permission_mode':'private','max_concurrent_tasks':1,
                          'model':settings['model'],'thinking_level':settings['thinking_level'],'service_tier':settings['service_tier'],
                          'instructions':value['instructions'][role]}
                if any(a.get(k)!=v for k,v in expected.items()):raise Rejected('Provisioned agent readback differs; retain unknown intent')
                return ident
            agents[role]=step(role,args,read_agent)
        def read_squad(response):
            ident=canonical_uuid(response.get('id'));s=cli.call(['squad','get',ident])
            if any(s.get(k)!=v for k,v in {'workspace_id':value['scope']['workspace_id'],'id':ident,'name':value['name'],'description':marker,'creator_id':value['actor']}.items()):raise Rejected('Squad readback differs')
            return ident
        squad=step('squad',['squad','create','--name',value['name'],'--description',marker,'--leader',agents['leader']],read_squad)
        for role,agent in agents.items():
            current=rows(cli.call(['squad','member','list',squad]))
            if any(x.get('squad_id')!=squad for x in current):raise Rejected('Foreign membership')
            matches=[x for x in current if x.get('member_id')==agent]
            if matches:
                if len(matches)!=1 or matches[0].get('member_type')!='agent' or matches[0].get('role','').lower()!=role:raise Rejected('Unexpected squad membership')
                continue
            def member_read(response,role=role,agent=agent):
                current=rows(cli.call(['squad','member','list',squad]))
                if any(x.get('squad_id')!=squad for x in current):raise Rejected('Foreign membership')
                found=[x for x in current if x.get('member_id')==agent and x.get('member_type')=='agent' and x.get('role','').lower()==role]
                if len(found)!=1:raise Rejected('Membership readback differs')
                return agent
            step('member-'+role,['squad','member','add',squad,'--member-id',agent,'--type','agent','--role',role],member_read)
        final=selected(cli,squad)
        if {a['role']:a['id'] for a in final['agents']}!=agents:raise Rejected('Unexpected final role mapping')
        result={'state':'CONFIRMED','squad_id':squad,'agents':agents,'project':value['project'],'frontend':settings['frontend'],
                'frontend_delivery':'FILE_HANDOFF' if settings['frontend']=='Codex Local' else 'UNVERIFIED_LOCAL_FILE_FALLBACK',
                'business_effects':0,'new_runs':0,'model_execution':'NOT_RUN'}
        tree.write(prefix+'/result.json',canonical_json_bytes(result))
        return result
