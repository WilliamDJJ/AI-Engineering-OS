"""Dormant, evidence-driven domain and authority admission.

A real acceptance is read from the independent Reviewer via an exact native
comment read, never minted here. Isolated tests inject a reader marked non-live;
that yields only TEST_ONLY domains and can never construct a real transport.
"""
from __future__ import annotations
from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
from .health import bounded
from .native_comments import CommentAcquisition
from .domain import GateClosed,OwnedTree,checked_path,identity,source_identity,candidate_source_identity,remote_id,path_key
from .local import Rejected,canonical_uuid,fields,strict_json
from .protocol.rendering import canonical_json_bytes,content_sha256,project_marker,render_project_description

from .deployment import Deployment

REVIEW_RUN_BYTES = 4_194_304
REVIEW_RUN_DEPTH = 32
REVIEW_RUN_ITEMS = 65_536
REVIEW_RUN_ROWS = 4_096


def review_run_inventory(data):
    """One complete CLI inventory, with bounds before allocating JSON objects.

    Strings, keys, scalars and containers each consume one item. The byte and
    token ceilings bound decoded text and object allocation independently of
    history size. This allowance is not used for comments or local documents.
    """
    from .local import _decode_json
    import math
    if not isinstance(data, bytes) or len(data) > REVIEW_RUN_BYTES:
        raise GateClosed('Reviewer run inventory byte limit exceeded')
    depth = items = 0
    quoted = escaped = primitive = False
    for byte in data:
        if quoted:
            if escaped: escaped = False
            elif byte == 92: escaped = True
            elif byte == 34: quoted = False
            continue
        if byte in b' \t\n\r,:]}': primitive = False
        elif byte == 34:
            quoted = True; items += 1; primitive = False
        elif byte in b'[{':
            depth += 1; items += 1; primitive = False
            if depth > REVIEW_RUN_DEPTH:
                raise GateClosed('Reviewer run inventory nesting limit exceeded')
        elif not primitive:
            items += 1; primitive = True
        if byte in b']}': depth -= 1
        if items > REVIEW_RUN_ITEMS:
            raise GateClosed('Reviewer run inventory item limit exceeded')
    try:
        rows = _decode_json(data, REVIEW_RUN_BYTES)
    except (Rejected, RecursionError, ValueError, OverflowError) as error:
        raise GateClosed('Invalid reviewer run inventory JSON') from error
    if not isinstance(rows, list) or len(rows) > REVIEW_RUN_ROWS:
        raise GateClosed('Unsupported reviewer run inventory or row limit exceeded')
    # JSON exponent overflow and escaped invalid Unicode must not pass syntax
    # validation. Iteration is bounded by the pre-allocation token ceiling.
    pending = [rows]
    while pending:
        value = pending.pop()
        if isinstance(value, dict): pending.extend(value.keys()); pending.extend(value.values())
        elif isinstance(value, list): pending.extend(value)
        elif isinstance(value, float) and not math.isfinite(value):
            raise GateClosed('Invalid reviewer run inventory number')
        elif isinstance(value, str):
            try: value.encode('utf-8')
            except UnicodeError as error: raise GateClosed('Invalid reviewer run inventory text') from error
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or any(not isinstance(row.get(k), str) for k in
                ('id', 'agent_id', 'issue_id', 'runtime_id', 'status')):
            raise GateClosed('Malformed reviewer run inventory row')
        try:
            for key in ('id', 'agent_id', 'issue_id', 'runtime_id'): canonical_uuid(row[key])
        except Rejected as error: raise GateClosed('Malformed reviewer run inventory identity') from error
        if not row['status'] or len(row['status']) > 64 or row['id'] in seen:
            raise GateClosed('Invalid or duplicate reviewer run inventory row')
        seen.add(row['id'])
    return rows


def digest(value):
    return content_sha256(canonical_json_bytes(value))


def document_marker(content, prefix):
    lines=[x for x in content.splitlines() if x.startswith(prefix+' ')]
    if len(lines)!=1:
        raise GateClosed('One exact evidence marker required')
    return strict_json(lines[0][len(prefix)+1:].encode())


class NativeEvidenceReader(CommentAcquisition):
    """Fixed read-only native comments, owned config cwd, no profile loading.

    This pre-domain reader launches no business effects and holds no writer lock.
    The exact current task environment is preserved. Raw CLI diagnostics are not
    retained. A real config cannot supply a custom callable or executable script.
    """
    production=True
    def __init__(self, executable, executable_sha256, cwd, *, deployment, profile=None):
        self.deployment=deployment
        from .scope import service_profile_args
        self.profile_args=service_profile_args(profile,deployment=self.deployment)
        self.executable=checked_path(Path(executable))
        if self.executable.name != 'multica' or not os.access(self.executable,os.X_OK):
            raise Rejected('Pinned Multica binary required')
        self.sha=executable_sha256
        self.cwd=OwnedTree(Path(cwd))
        self.check()

    def _read(self,args,limit):
        from .provider import OwnedChild
        from .health import CURRENT
        scope=CURRENT.get()
        domain=scope.session.domain if scope and scope.session else None
        return OwnedChild(domain).run(args,self.cwd.root,category='ADMISSION_READ',output_limit=limit)

    @bounded
    def verify_review_run(self,row):
        task=canonical_uuid(row.get('source_task_id'))
        args=[str(self.executable),*self.profile_args,'--workspace-id',self.deployment.binding('workspace'),'--server-url',self.deployment.value['endpoint'],
              'issue','runs',self.deployment.binding('coordination_issue'),'--output','json']
        rc,out,err=self._read(args,REVIEW_RUN_BYTES)
        cp=subprocess.CompletedProcess(args,rc,out,err)
        if cp.returncode or cp.stderr.strip() or len(cp.stdout)>REVIEW_RUN_BYTES:raise GateClosed('Reviewer run lookup incomplete')
        rows=review_run_inventory(cp.stdout)
        found=[r for r in rows if r.get('id')==task]
        if len(found)!=1 or found[0].get('agent_id')!=self.deployment.binding('reviewer') or found[0].get('issue_id')!=self.deployment.binding('coordination_issue') or found[0].get('runtime_id')!=self.deployment.binding('runtime') or found[0].get('status')!='completed':raise GateClosed('Actual completed Mac Reviewer source run required')


    def check(self):
        self.cwd.path('.')
        if content_sha256(self.executable.read_bytes())!=self.sha:
            raise GateClosed('Evidence reader executable drift')



def configured_reader(config, *, deployment):
    """Select only configured member auth in genuine context; preserve task auth.

    This factory is read-only. Effect/lifecycle consumers retain their independent
    task-context gates. Explicit NativeEvidenceReader(profile=None) stays available.
    """
    from .scope import evidence_profile
    service=config['service']
    return NativeEvidenceReader(service['cli'],service['cli_sha256'],service['cwd'],
                                profile=evidence_profile(service,deployment=deployment),deployment=deployment)


@dataclass(frozen=True)
class Layout:
    system: Path
    desktop: Path
    domain_root: Path
    evidence_root: Path
    test: bool=False
    deployment: Deployment | None=None

    @property
    def incubator(self):
        # Isolated legacy fixtures relocate the complete configured Desktop tree.
        if self.test and self.desktop!=self.deployment.path('desktop'):
            return self.desktop/self.deployment.path('incubator').relative_to(self.deployment.path('desktop'))
        return self.deployment.path('incubator')

    @classmethod
    def native(cls, deployment):
        if deployment.test:raise Rejected('Native layout cannot use mock deployment')
        return cls(deployment.path('system'),deployment.path('desktop'),deployment.path('state'),deployment.path('evidence_root'),False,deployment)

    @classmethod
    def isolated(cls, root, *, deployment):
        root=checked_path(Path(root))
        if not root.is_relative_to(deployment.path('scratch')):raise Rejected('Isolated layout must be owned scratch')
        return cls(root,root/'Desktop',root/'domain',root,True,deployment)


class Admission:
    @bounded
    def __init__(self, config, reader, *, layout=None, deployment=None, consumer_binding=None):
        self.deployment=Deployment.from_config(config,deployment or (layout.deployment if layout else getattr(reader,"deployment",None)))
        self.consumer_binding=consumer_binding
        if consumer_binding is not None:
            from .predecessor_read import Binding
            if type(consumer_binding) is not Binding or config.get('schema_version')!=4:
                raise GateClosed('Explicit supported predecessor read binding required')
        self.config=config
        self.reader=reader
        self.layout=layout or Layout.native(self.deployment)
        self.test=self.layout.test
        if bool(reader.production)==self.test:
            raise GateClosed('Real evidence and isolated dependencies cannot be mixed')
        self.native=config.get('schema_version') in (2,3,4)
        self.evolved=config.get('schema_version')in (3,4)
        from .fresh import is_initial
        self.fresh=is_initial(config)
        self.historical=False;self.store=None
        required={'schema_version','domain_id','generation','root','source_sha256',
                  'workspace_id','authority','scope_evidence','lanes','actor','review','service'}
        if self.native:required|={'deployment_mode','legacy_migration_status','candidate_source_sha256'}
        if self.fresh:required|={'revision','ordinary_policy','config_path','fresh_setup'}
        elif self.evolved:required|={'revision','predecessor','genesis','ordinary_policy','evolution_plan','config_path'}
        fields(config,required,{'canary_requests','guidance','service_transition','control_transition','identity_contract','deployment','installation','fresh_setup','isolated_runner','relay'})
        if 'relay' in config:
            from .relay import validate_config
            validate_config(config['relay'])
        if 'isolated_runner' in config:
            from .isolated_runner import Evidence
            if not self.test or type(reader) is not Evidence:
                raise GateClosed('Isolated Runner requires its bound isolated evidence/layout')
            reader.context.assert_config(config,self.layout)
        if config['schema_version'] not in (1,2,3,4) or type(config['generation']) is not int or config['generation']<1:
            raise GateClosed('Invalid domain version/generation')
        from .scope import validate_applicability
        self.applicability=validate_applicability(config,test=self.test,deployment=self.deployment)
        if not self.test and config['schema_version']!=4:raise GateClosed('Historical schema is read-only; installed successor required')
        if config['schema_version']==4:
            from .installation import verify
            verify(config,consumer_binding=self.consumer_binding)
        canonical_uuid(config['domain_id'])
        if config['workspace_id']!=self.deployment.binding('workspace') or config['root']!=str(self.layout.domain_root):
            raise GateClosed('Operational root/workspace mismatch')
        if self.consumer_binding is None and config['source_sha256']!=source_identity():raise GateClosed('Candidate source changed')
        authority=config['authority']
        if authority!=self.deployment.value['authorities']['original']:
            raise GateClosed('Wrong authority provenance')
        if content_sha256(Path(self.deployment.value["authorities"]["original"]["path"]).read_bytes())!=self.deployment.value["authorities"]["original"]["sha256"]:
            raise GateClosed('Authority bytes differ')
        metadata=strict_json((Path(self.deployment.value["authorities"]["original"]["path"]).parent/'authority.json').read_bytes())
        if metadata.get('sha256')!=self.deployment.value["authorities"]["original"]["sha256"] or metadata.get('source_kind')!='explicit_user_attachment':
            raise GateClosed('Source provenance differs')
        canonical_uuid(config['actor']['id'])
        if config['actor'] not in ([{'id':x,'type':'agent'} for x in (self.deployment.binding('lead'),self.deployment.binding('architect'),self.deployment.binding('builder'),self.deployment.binding('reviewer'))]+[{'id':self.deployment.binding('human'),'type':'member'}]):
            raise GateClosed('Actor is outside the authorized Mac identities')
        if self.native:
            if self.consumer_binding is None and config['candidate_source_sha256']!=candidate_source_identity():raise GateClosed('Full candidate source changed')
        else:fields(config['scope_evidence'],{'U1','U2'})
        for ref in config['scope_evidence'].values():
            path=checked_path(Path(ref['path']))
            if not self.native and not path.is_relative_to(self.layout.evidence_root):raise GateClosed('Scope evidence outside admitted evidence root')
            if content_sha256(OwnedTree(path.parent).read(path.name))!=ref['sha256']:
                raise GateClosed('Scope witness changed')
        self.core={k:v for k,v in config.items() if k!='review'}
        self.core_sha=digest(self.core)
        self._validate_lanes()
        if self.fresh:
            from .fresh import validate_config,verify_authority,review_binding
            validate_config(config,self.deployment);verify_authority(self)
            self._review(config['review'],'AIEB-FRESH-ADMISSION-V1',review_binding(config))
        elif self.evolved:
            from .evolution import validate_successor,validate_plan_config,read,review_binding
            validate_successor(config,deployment=self.deployment,consumer_binding=self.consumer_binding);plan=read(config['evolution_plan']);validate_plan_config(config,plan)
            self._review(config['review'],('AIEB-INSTALL-EVOLUTION-V1' if config['schema_version']==4 else 'AIEB-M4-EVOLUTION-V1'),review_binding(config,plan,deployment=self.deployment))
        elif self.native:
            self._review(config['review'],'AIEB-NATIVE-ADMISSION-V1',{
                'result':'NATIVE_ADMISSION_PASS','deployment_mode':config['deployment_mode'],
                'domain_id':config['domain_id'],'generation':config['generation'],
                'runtime_source_sha256':config['source_sha256'],'candidate_source_sha256':config['candidate_source_sha256'],
                'config_core_sha256':self.core_sha,'authority_sha256':self.deployment.value["authorities"]["original"]["sha256"],
                'amendment_sha256':self.applicability['amendment_sha256'],'preflight_sha256':self.applicability['preflight_sha256']})
        else:self._review(config['review'],'AIEB-ISOLATION-V1',{
            'result':'ISOLATION_PASS','domain_id':config['domain_id'],'generation':config['generation'],
            'candidate_sha256':config['source_sha256'],'config_sha256':self.core_sha,
            'scope_sha256':{k:v['sha256'] for k,v in config['scope_evidence'].items()}})
        self.sha=digest(config)
        self.identity_witnesses={}
        if config.get('identity_contract'):
            from .identity_upgrade import require_enrolled,completion
            self.identity_witnesses=require_enrolled(config,deployment=self.deployment)
            self.identity_witnesses.update(completion(config))

    def _comment(self, ref, author, author_type):
        fields(ref,{'issue_id','comment_id','sha256'})
        row=self.reader.comment(ref)
        if (row.get('id'),row.get('issue_id'),row.get('author_id'),row.get('author_type')) != (
            ref['comment_id'],ref['issue_id'],author,author_type):raise GateClosed('Evidence author/identity mismatch')
        if self.evolved and author==self.deployment.binding('reviewer') and self.reader.production:self.reader.verify_review_run(row)
        content=row.get('content')
        if not isinstance(content,str) or content_sha256(content.encode())!=ref['sha256'] or row.get('content_truncated'):
            raise GateClosed('Evidence contents changed/incomplete')
        return content

    def _review(self, ref, prefix, expected):
        content=self._comment(ref,self.deployment.binding('reviewer'),'agent')
        if content.splitlines()[0]!='REVIEW_PASS' or document_marker(content,prefix)!=expected:
            raise GateClosed('Independent scoped review does not bind this candidate')

    @bounded
    def recheck(self):
        # Reconsume actual bytes and author-attributed readback; no cached PASS.
        if self.historical:
            from .evolution import historical
            if self.consumer_binding is not None:self.consumer_binding.verify_historical()
            historical(self.config,self.reader,deployment=self.deployment);return self
        return Admission(self.config,self.reader,layout=self.layout,deployment=self.deployment,consumer_binding=self.consumer_binding)

    def bind_store(self,store):
        self.store=store
        if self.evolved:
            from .evolution import chain
            chain(store.domain.tree.root,self.config,store.db,consumer_binding=self.consumer_binding)
        elif store.db.execute("SELECT 1 FROM sqlite_master WHERE name='admission_revisions'").fetchone():
            raise GateClosed('Committed successor forbids genesis fallback')

    def ancestor(self,sha,table,key,data):
        if sha==self.sha:return self
        if not self.evolved or self.store is None:raise Rejected('Foreign admission')
        from .evolution import chain
        import copy
        configs,plans=chain(self.config['root'],self.config,self.store.db,consumer_binding=self.consumer_binding)
        if sha not in configs:raise Rejected('Unknown ancestor authority')
        boundary=plans.get(configs[sha].get('revision',0)+1)
        member=boundary and boundary['before_config_sha256']==sha and any(r.get('key' if table=='projects' else 'id')==key and strict_json(r['data'].encode())==data for r in boundary['before']['tables'][table])
        if not member:raise Rejected('Old authority cannot admit a new or changed record')
        obj=copy.copy(self);obj.config=configs[sha];obj.sha=sha;obj.core={k:v for k,v in obj.config.items() if k!='review'};obj.core_sha=digest(obj.core)
        obj.evolved=False;obj.historical=True;obj.recheck();return obj

    def _validate_lanes(self):
        lanes=self.config['lanes']
        if not isinstance(lanes,list) or (not lanes and not self.config.get('fresh_setup')):raise GateClosed('Exact lanes required')
        keys=set();roots=set();kinds=[]
        for lane in lanes:
            fields(lane,{'key','kind','root','idea_root','project_id','resource_id'})
            canonical_uuid(lane['key'])
            root=checked_path(Path(lane['root']),exists=False)
            if lane['key'] in keys or path_key(root) in roots:raise GateClosed('Duplicate admitted lane')
            keys.add(lane['key']);roots.add(path_key(root));kinds.append(lane['kind'])
            if root.parent!=self.layout.desktop or root in (self.layout.system,self.layout.incubator):
                raise GateClosed('Formal projects must be exact independent Desktop peers')
            if lane['kind']=='M2' and root!=self.layout.desktop/self.deployment.value['fixture_policy']['m2_folder']:
                raise GateClosed('M2 fixture root differs')
            if lane['kind']=='M3':
                idea=checked_path(Path(lane['idea_root']),exists=False)
                if idea.parent!=self.layout.incubator:raise GateClosed('M3 requires exact idea subdirectory')
            elif lane['idea_root'] is not None:raise GateClosed('Unexpected idea root')
            if lane['kind'] not in ('M2','M3','ORDINARY'):raise GateClosed('Unknown lane kind')
            for key in ('project_id','resource_id'):
                if lane[key] is not None:remote_id(lane[key], deployment=self.deployment)
            if bool(lane['project_id'])!=bool(lane['resource_id']):raise GateClosed('Known bindings must be paired')
        if kinds.count('M2')>1 or kinds.count('M3')>1:raise GateClosed('Fixture project ceiling exceeded')
        canaries=self.config.get('canary_requests',[])
        if not isinstance(canaries,list) or len(canaries)>2:raise GateClosed('M4 canary issue ceiling exceeded')
        seen=set()
        for item in canaries:
            fields(item,{'request_id','project_key'})
            canonical_uuid(item['request_id'])
            if item['request_id'] in seen or item['project_key'] not in keys or self.lane(item['project_key'])['kind'] not in ('M2','M3'):
                raise GateClosed('Unadmitted or duplicate M4 canary')
            seen.add(item['request_id'])

    def lane(self, key):
        matches=[x for x in self.config['lanes'] if x['key']==key]
        if not matches and self.store is not None and (self.evolved or self.historical):
            from .operations import dynamic_lane
            matches=[dynamic_lane(self,key)]
        if len(matches)!=1:raise Rejected('Unknown operational lane')
        return matches[0]

    def authorize(self, action, binding, decision):
        """Consumes source decisions, never fabricates a later human message."""
        self.recheck()
        if action=='execute' and self.is_canary(binding.get('request_id')):raise Rejected('M4 canary execution is forbidden')
        if self.evolved and self.store is not None and action in ('publish','execute'):
            old=self.store.request(binding.get('request_id'),required=False)
            effect=self.store.effect(str(binding.get('request_id'))+':execute') if action=='execute' else None
            prior=(effect['target']['approval'] if effect else None) if action=='execute' else (old['data']['approval'] if old else None)
            if prior and prior.get('admission_sha256')!=self.sha and prior['binding']==binding and prior['decision']==decision:
                self.validate_authority(action,binding,prior);return prior
        lane=self.lane(binding['project_key'])
        if self.fixture_authority({'decision':decision}):
            canary=self.is_canary(binding.get('request_id'))
            required={'source':self.deployment.value['fixture_policy']['source'],'sha256':self.deployment.value["authorities"]["original"]["sha256"]}
            if canary or lane['kind']=='M3':
                required['milestones']=decision.get('milestones')
                kinds={'M2','M3'} if canary else {'M2'}
                if not isinstance(required['milestones'],dict) or set(required['milestones'])!=kinds:
                    raise Rejected('Actual prerequisite milestone evidence required')
            if lane['kind'] not in ('M2','M3') or decision!=required:
                raise Rejected('Ordinary business cannot borrow fixture preauthorization')
            if action not in ('publish','execute','promote'):raise Rejected('Unapproved fixture action')
            if action=='promote' and lane['kind']!='M3':raise Rejected('Only the admitted M3 idea can promote')
        else:
            if action=='promote' and lane['kind']=='ORDINARY':
                from .operations import promotion_approval
                return promotion_approval(self,binding,decision)
            if action not in ('publish','execute') or self.is_canary(binding.get('request_id')):
                raise Rejected('Ordinary decisions apply only to ordinary publication/execution')
            content=self._comment(decision,self.deployment.binding('human'),'member')
            if document_marker(content,'AIEB-APPROVAL-V1')!={'action':action,'binding':binding}:
                raise Rejected('Explicit publication/execution decision does not bind this request')
        return {'mode':'SOURCE_AUTHORITY','action':action,'binding':binding,
                'decision':decision,'admission_sha256':self.sha}

    def validate_authority(self, action, binding, approval):
        if not isinstance(approval,dict) or approval.get('binding')!=binding:
            raise Rejected('Authority binding mismatch')
        if self.evolved and approval.get('admission_sha256')!=self.sha:
            row=self.store.request(binding.get('request_id'),required=False) if self.store else None
            if row:
                ancestor=self.ancestor(approval.get('admission_sha256'),'requests',row['id'],row['data'])
                prior=row['data']['approval'] if action=='publish' else (self.store.effect(row['id']+':execute') or {}).get('target',{}).get('approval')
                if prior!=approval:raise Rejected('Historical approval is not a recorded request/effect')
            elif action=='promote':
                project=self.store.project(binding['project_key']);ancestor=self.ancestor(approval.get('admission_sha256'),'projects',binding['project_key'],project['data'])
            else:raise Rejected('Absent historical request')
            return ancestor.validate_authority(action,binding,approval)
        if approval!=self.authorize(action,binding,approval.get('decision',{})):
            raise Rejected('Authority provenance mismatch')

    def reserve(self, domain, lane_key, *, create=False):
        if domain.read_only:domain.require_writer()
        domain.check()
        if domain.admission is not self:raise Rejected('Admission belongs to another domain')
        lane=self.lane(lane_key)
        old=domain.store.project(lane_key,required=False)
        if old and self.evolved:
            self.check_project(lane_key,old['data']);return old
        root=checked_path(Path(lane['root']),exists=False)
        if create and root.exists() and domain.store.project(lane_key,required=False) is None:
            raise Rejected('Unknown existing M2 destination; creation never adopts it')
        def reservation(root_identity):
            value={'root':str(root),'root_identity':root_identity,'destination_key':path_key(root),
                   'lane':lane_key,'admission_sha256':self.sha}
            if lane['kind']=='M2' and lane['project_id'] is None:
                binding={'envelope':domain.envelope,'project_key':lane_key,'root':str(root),
                         'authority_sha256':self.deployment.value["authorities"]["original"]["sha256"],'admission_sha256':self.sha}
                value.update(registration=binding,remote_title=self.deployment.value['fixture_policy']['m2_folder'],
                    remote_description=render_project_description(marker=project_marker(
                        request_id=lane_key,packet_sha256=digest(binding),workspace_id=self.deployment.binding('workspace'),
                        destination_key_sha256=content_sha256(path_key(root).encode()))).decode())
            return value
        if not root.exists():
            if not create or lane['kind']!='M2':raise Rejected('Owned M2 root initialization required')
            pending=reservation(None)
            domain.store.reserve_project(lane_key,pending)
            if not domain.store.intent(lane_key+':local-root','local-root',{'root':str(root),'admission':self.sha}):
                raise Rejected('Uncertain local root creation; do not recreate')
            root.mkdir(mode=0o700)
            tree=OwnedTree(root)
            tree.write('.ai/new-domain-owner.json',canonical_json_bytes({'domain':domain.envelope,'lane':lane_key}))
            tree.write('AGENTS.md',b'# Mac fixture project\n\nRead .ai/PROJECT.md and the approved request. Keep publication, execution, independent review and human Done separate.\n')
            tree.write('.ai/PROJECT.md',b'# M2 fixture\n\nLocal standard-library Markdown checklist validator. No network, credentials or execution of input. Requirements and real frontend draft remain coordinator-owned. Business engineering is NOT_RUN.\n')
            data={**pending,'root_identity':self.deployment.identity(root)}
            with domain.store.db:
                domain.store.db.execute('UPDATE projects SET data=? WHERE key=?',(canonical_json_bytes(data).decode(),lane_key))
                domain.store.event('LOCAL_ROOT_READY',lane_key,{'root_identity':self.deployment.identity(root)})
            domain.store.disposition(lane_key+':local-root','COMMITTED',{'root_identity':self.deployment.identity(root)})
        data=reservation(self.deployment.identity(root))
        old=domain.store.project(lane_key,required=False)
        if old and old['data']!=data:raise Rejected('Reservation changed')
        domain.store.reserve_project(lane_key,data)
        if lane['project_id']:
            domain.store.bind_project(lane_key,project_id=lane['project_id'],resource_id=lane['resource_id'])
        return domain.store.project(lane_key)

    def check_project(self, key, data):
        if self.evolved and data.get('admission_sha256')!=self.sha:
            return self.ancestor(data.get('admission_sha256'),'projects',key,data).check_project(key,data)
        lane=self.lane(key)
        if data['root']!=lane['root'] or data.get('admission_sha256')!=self.sha or data.get('lane')!=key:
            raise Rejected('Unadmitted root/project reservation')

    def check_binding(self, store, key, field, value):
        lane=self.lane(key)
        if lane[field]==value:return
        kind='project' if field=='project_id' else 'resource'
        effect=store.effect(key+':'+kind)
        if not effect or effect['disposition']!='COMMITTED' or effect['response'].get('id')!=value:
            raise Rejected('Remote ID is neither explicitly admitted nor a verified reserved effect')

    def is_canary(self, request_id):
        return any(x['request_id']==request_id for x in self.config.get('canary_requests',[]))

    def fixture_authority(self, approval):
        source=self.deployment.value['fixture_policy'].get('source')
        return bool(source) and approval['decision'].get('source')==source

    def fixture_requests(self, store, project_key):
        # Lane identity remains immutable. Request authority, not the lane name,
        # distinguishes the bounded fixture from later separately approved work.
        rows=[store.request(x['id']) for x in store.db.execute('SELECT id FROM requests')]
        return [r for r in rows if r['data']['project_key']==project_key
                and not self.is_canary(r['id']) and self.fixture_authority(r['data']['approval'])]

    def check_execution(self, row, approval):
        if self.is_canary(row['id']):raise Rejected('M4 canary execution is forbidden')
        if self.fixture_authority(approval) and not self.fixture_authority(row['data']['approval']):
            raise Rejected('Ordinary execution cannot borrow fixture preauthorization')

    def verify_milestones(self, store, refs, *, kinds=frozenset({'M2','M3'})):
        fields(refs,set(kinds))
        for kind,ref in refs.items():
            rows=[row for lane in self.config['lanes'] if lane['kind']==kind
                  for row in self.fixture_requests(store,lane['key'])]
            if len(rows)!=1 or rows[0]['phase']!='COMPLETED' or not rows[0]['handoff']:
                raise GateClosed('M2/M3 functional handoff is not committed')
            row=rows[0];store.read_blob(row['handoff']['sha256'])
            self._review(ref,'AIEB-MILESTONE-V1',{'result':'PASS','kind':kind,
                'domain_id':self.config['domain_id'],'request_id':row['id'],'issue_id':row['issue_id'],
                'handoff_sha256':row['handoff']['sha256']})

    def check_request(self, store, request_id, data):
        if self.evolved and data.get('native_origin',{}).get('admission_sha256')!=self.sha:
            return self.ancestor(data.get('native_origin',{}).get('admission_sha256'),'requests',request_id,data).check_request(store,request_id,data)
        lane=self.lane(data['project_key'])
        if self.native:
            origin=data.get('native_origin')
            fields(origin,{'envelope','draft_receipt_sha256','discussion_sha256','admission_sha256'})
            if origin['envelope']!=store.domain.envelope or origin['admission_sha256']!=self.sha:
                raise Rejected('Foreign operational identity cannot enter native request registry')
            tree=OwnedTree(Path(lane['root']));base='.ai/drafts/'+canonical_uuid(request_id)
            if (origin['draft_receipt_sha256']!=content_sha256(tree.read(base+'/draft.json')) or
                origin['discussion_sha256']!=content_sha256(tree.read(base+'/discussion.json'))):
                raise Rejected('Native frontend provenance changed')
        self.validate_authority('publish',data['approval']['binding'],data['approval'])
        if self.is_canary(request_id):
            scope=next(x for x in self.config['canary_requests'] if x['request_id']==request_id)
            if scope['project_key']!=data['project_key']:raise Rejected('Canary project mismatch')
            self.verify_milestones(store,data['approval']['decision']['milestones'])
        elif lane['kind'] in ('M2','M3'):
            fixtures=self.fixture_requests(store,lane['key'])
            if self.fixture_authority(data['approval']):
                if any(r['id']!=request_id for r in fixtures):raise Rejected('Fixture issue ceiling exceeded')
                if lane['kind']=='M3':
                    self.verify_milestones(store,data['approval']['decision']['milestones'],kinds={'M2'})
            else:
                if len(fixtures)!=1 or fixtures[0]['phase']!='COMPLETED' or not fixtures[0]['handoff']:
                    raise GateClosed('Fixture handoff required before ordinary continuation')
                store.read_blob(fixtures[0]['handoff']['sha256'])

    def open(self, *, create=False):
        if self.historical or self.consumer_binding is not None:raise GateClosed('Read/historical evidence is never an operational permit')
        # Domain.from_admission performs the complete fresh admission at the open boundary.
        from .domain import Domain
        return Domain.from_admission(self,create=create)


def load_admission(config_path, *, reader=None, layout=None, deployment=None, consumer_binding=None):
    path=checked_path(Path(config_path))
    config=strict_json(OwnedTree(path.parent).read(path.name))
    deployment=Deployment.from_config(config,deployment or (layout.deployment if layout else getattr(reader,"deployment",None)))
    if reader is None:
        reader=configured_reader(config,deployment=deployment)
    if config.get('schema_version')in (3,4):
        from .evolution import configuration_path
        if path!=configuration_path(config,layout.system if layout else deployment.path("system"),deployment=deployment):raise Rejected('Loaded path differs from reviewed successor')
    return Admission(config,reader,layout=layout,deployment=deployment,consumer_binding=consumer_binding)
