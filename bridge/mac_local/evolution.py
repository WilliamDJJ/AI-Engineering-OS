"""Explicit, reviewed, append-only evolution of the existing native domain."""
from . import platform_service as platform
from .health import poll,remaining
from pathlib import Path
from .deployment import Deployment
from contextlib import contextmanager,closing,nullcontext
import os,fcntl,sqlite3,json,uuid,copy,time
from .domain import OwnedTree,checked_path,identity,GateClosed,source_identity,candidate_source_identity
from .local import strict_json,fields,now,Rejected
from .fs_identity import matches,runtime
from .protocol.rendering import canonical_json_bytes,content_sha256

TABLES={'meta':'key','projects':'key','requests':'id','effects':'key','events':'seq'}
MUTABLE=('AGENTS.md','.ai/PROJECT.md','.ai/DECISIONS.md')
EXTENSION='CREATE TABLE admission_revisions(revision INTEGER PRIMARY KEY,parent_sha256 TEXT,config_sha256 TEXT UNIQUE NOT NULL,config_blob_sha256 TEXT NOT NULL,review_blob_sha256 TEXT NOT NULL,plan_sha256 TEXT NOT NULL,committed_at TEXT NOT NULL)'
CONTRACT={'schema_version':1,'identities':'same genesis/root/SQLite/runner-lock UUID and generation',
 'original_rows':'byte-exact original table values and event prefix; no deletion/rewrite',
 'artifacts_projections':'all original blobs and receipt/handoff/onboarding evidence retained',
 'allowed_deltas':['journaled owned stopped-service owner/plist projection with immutable prior copies','immutable blobs','admission_revisions contiguous inserts','ADMISSION_EVOLVED event','ONBOARDING_ORIGIN_BOUND events','evolution intent/result projections'],
 'legacy_import':'FORBIDDEN','reset':'FORBIDDEN'}

def digest(v):return content_sha256(canonical_json_bytes(v))
def preservation_contract(config):
    value=copy.deepcopy(CONTRACT)
    if config.get('service_transition',{}).get('kind')=='INSTALLED_RUNTIME':
        value['allowed_deltas'] += ['reviewed installed interpreter/module/closure transition; same domain and service ownership']
    elif config.get('service_transition'):
        value['allowed_deltas'] += ['new private-cwd stdio files only; no old log access or move',
          'immutable pending-bootstrap terminal result SUPERSEDED_BY_OWNED_STOP bound to reviewed stop evidence; no success or retry inferred']
    if config.get('control_transition'):
        value['allowed_deltas'] += ['explicit stopped legacy-fault reference retirement in one synchronized control journal; old request/ack bytes unchanged; never retrospective cancellation']
    if config.get('identity_contract'):
        value['allowed_deltas'] += ['one reviewed current APFS enrollment, immutable compatibility record and consistent SQLite backup; no historical identity rewrite']
    return value
def read(path):return strict_json(OwnedTree(Path(path).parent).read(Path(path).name))
def db_read(root):
    path=OwnedTree(Path(root)).path('state.sqlite3');st=path.stat()
    if st.st_nlink!=1 or st.st_uid!=os.getuid() or st.st_mode&0o077:raise Rejected('Unsafe existing database')
    for ext in ('-wal','-shm'):
        side=Path(str(path)+ext)
        if os.path.lexists(side):
            checked_path(side);v=side.stat()
            if v.st_nlink!=1 or v.st_uid!=os.getuid() or v.st_mode&0o077:raise Rejected('Unsafe SQLite sidecar')
    db=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=5)
    try:
        db.row_factory=sqlite3.Row
        deadline=time.monotonic()+5
        db.set_progress_handler(lambda: time.monotonic()>=deadline,1000)
        with closing(db.cursor()) as cursor:
            cursor.execute('PRAGMA query_only=ON')
            if cursor.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise Rejected('Corrupt database')
        db.set_progress_handler(None,0)
        return db
    except BaseException:
        db.close()
        raise

@contextmanager
def writer_probe(root):
    tree=OwnedTree(Path(root));path=tree.path('runner.lock')
    fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        if st.st_nlink!=1 or st.st_uid!=os.getuid():raise Rejected('Unsafe writer lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        from .fs_identity import persistent_fd,persistent
        pinned=persistent_fd(fd,path)
        if persistent(path)!=pinned or runtime(path)!=[st.st_dev,st.st_ino]:raise Rejected('Writer lock substituted during acquisition')
        yield
        if persistent(path)!=pinned or runtime(path)!=[st.st_dev,st.st_ino]:raise Rejected('Writer lock changed while held')
    finally:os.close(fd)

def snapshot(root,contract=None, *, deployment=None):
    if contract is None:
        from .identity_upgrade import committed
        contract=committed(root, deployment=deployment)
    tree=OwnedTree(Path(root));db=db_read(root)
    try:
        present={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if present not in (set(TABLES),set(TABLES)|{'admission_revisions'}):raise Rejected('Unknown schema extension')
        if dict(db.execute('SELECT key,value FROM meta'))!={'schema':'1','domain_digest':content_sha256(canonical_json_bytes(read(tree.path('domain.json'))))}:raise Rejected('Foreign store metadata')
        tables={t:[dict(r) for r in db.execute('SELECT * FROM '+t+' ORDER BY '+key)] for t,key in TABLES.items()}
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='admission_revisions'").fetchone():
            tables['admission_revisions']=[dict(r) for r in db.execute('SELECT * FROM admission_revisions ORDER BY revision')]
    finally:db.close()
    files={};onboarding={}
    for name in ('fault-stop-request.json','fault-stop-ack.json'):
        if tree.path(name).exists():files[str(tree.path(name))]=content_sha256(tree.read(name))
    for p in sorted(tree.path('artifacts').glob('*')):
        if not p.is_file():raise Rejected('Unexpected artifact')
        raw=tree.read('artifacts/'+p.name)
        if content_sha256(raw)!=p.name:raise Rejected('Artifact mismatch')
        files[str(p)]=p.name
    if tree.path('submissions').exists():
        for item in sorted(tree.path('submissions').rglob('*')):
            if item.is_file():files[str(item)]=content_sha256(tree.read(str(item.relative_to(tree.root))))
    if tree.path('control').exists():
        for item in sorted(tree.path('control').glob('*.json')):
            files[str(item)]=content_sha256(tree.read(str(item.relative_to(tree.root))))
    for row in tables['projects']:
        data=strict_json(row['data'].encode());pt=OwnedTree(Path(data['root']))
        if not matches(pt.root,data['root_identity'],contract):raise Rejected('Registered root replaced')
        outbox=pt.path('.ai/bridge/outbox')
        if outbox.exists():
            for p in sorted(outbox.rglob('*')):
                if p.is_file():files[str(p)]=content_sha256(pt.read(str(p.relative_to(pt.root))))
        for request in tables['requests']:
            if strict_json(request['data'].encode())['project_key']!=row['key']:continue
            draft=pt.path('.ai/drafts/'+request['id'])
            for item in sorted(draft.glob('*')):
                if item.is_file():files[str(item)]=content_sha256(pt.read(str(item.relative_to(pt.root))))
        if data.get('promotion'):
            manifest=read(pt.path('.ai/onboarding.json'));hashes=manifest['files'];frozen={}
            origins=[strict_json(e['data'].encode()) for e in tables['events'] if e['kind']=='ONBOARDING_ORIGIN_BOUND' and e['key']==row['key']]
            if origins and origins[0]!={'root':str(pt.root),'files':hashes}:raise Rejected('Original onboarding record changed')
            for rel,h in hashes.items():
                raw=pt.read(rel)
                # First evolution freezes genuine original active memory only.
                if origins and rel in MUTABLE:
                    if not raw.strip() or content_sha256(tree.read('artifacts/'+h))!=h:raise Rejected('Original/current memory unavailable')
                elif content_sha256(raw)!=h:raise Rejected('Onboarding originals need explicit reconciliation')
                files[str(pt.path(rel))]=content_sha256(raw);frozen[rel]=h
            for rel in ('.ai/onboarding.json','.ai/promotion-owner.json'):
                files[str(pt.path(rel))]=content_sha256(pt.read(rel))
            onboarding[row['key']]={'root':str(pt.root),'files':frozen}
    return {'schema_version':1,'root':str(tree.root),'root_identity':deployment.identity(tree.root),
      'db_identity':deployment.identity(tree.path('state.sqlite3')),'lock_identity':deployment.identity(tree.path('runner.lock')),
      'genesis_sha256':content_sha256(tree.read('domain.json')),'tables':tables,'files':files,'onboarding':onboarding}

def check_preserved(before,root,db=None,*,exact=False,contract=None, deployment=None):
    if contract is None:
        from .identity_upgrade import committed
        contract=committed(root, deployment=deployment)
    tree=OwnedTree(Path(root))
    for key,p in [('root_identity',tree.root),('db_identity',tree.path('state.sqlite3')),('lock_identity',tree.path('runner.lock'))]:
        if not matches(p,before[key],contract):raise Rejected('Preservation identity changed: '+key)
    if content_sha256(tree.read('domain.json'))!=before['genesis_sha256']:raise Rejected('Genesis changed')
    owned=db is None;db=db or db_read(root)
    try:
        for name,rows in before['tables'].items():
            order=TABLES.get(name,'revision');actual=[dict(r) for r in db.execute('SELECT * FROM '+name+' ORDER BY '+order)]
            preserved=(actual[:len(rows)]==rows if name in ('events','admission_revisions') else all(r in actual for r in rows))
            if (actual!=rows if exact else not preserved):raise Rejected('Original table rows changed: '+name)
        for name,h in before['files'].items():
            p=checked_path(Path(name))
            if content_sha256(OwnedTree(p.parent).read(p.name))!=h:raise Rejected('Preserved bytes changed: '+name)
    finally:
        if owned:db.close()

def evidence(config,reader, *, deployment=None):
    deployment=Deployment.from_config(config,deployment or getattr(reader,"deployment",None))
    from .admission import document_marker
    ref=config['review'];fields(ref,{'issue_id','comment_id','sha256'})
    poll();row=reader.comment(ref);poll()
    if row.get('id')!=ref['comment_id'] or row.get('issue_id')!=ref['issue_id'] or row.get('author_id')!=deployment.binding('reviewer') or row.get('author_type')!='agent':raise Rejected('Independent review author mismatch')
    if reader.production:reader.verify_review_run(row);poll()
    raw=row.get('content','').encode()
    if content_sha256(raw)!=ref['sha256'] or row.get('content_truncated') or not raw.startswith(b'REVIEW_PASS\n'):raise Rejected('Independent review bytes mismatch')
    return row

def historical(config,reader, *, deployment=None):
    deployment=Deployment.from_config(config,deployment or getattr(reader,"deployment",None))
    """Verify historical evidence; never returns an operational permit."""
    from .scope import validate_applicability
    from .admission import document_marker
    validate_applicability(config,test=True,deployment=deployment)
    deployment.authority('original')
    if config['authority']['sha256']!=deployment.value["authorities"]["original"]["sha256"]:raise Rejected('Historical authority differs')
    row=evidence(config,reader, deployment=deployment)
    from .fresh import is_initial,review_binding as fresh_binding
    if is_initial(config):
        if document_marker(row['content'],'AIEB-FRESH-ADMISSION-V1')!=fresh_binding(config):raise Rejected('Fresh historical review differs')
    elif config['schema_version']==2:
        expected={'result':'NATIVE_ADMISSION_PASS','deployment_mode':config['deployment_mode'],'domain_id':config['domain_id'],'generation':config['generation'],
          'runtime_source_sha256':config['source_sha256'],'candidate_source_sha256':config['candidate_source_sha256'],
          'config_core_sha256':digest({k:v for k,v in config.items() if k!='review'}),'authority_sha256':deployment.value["authorities"]["original"]["sha256"],
          'amendment_sha256':deployment.value["authorities"]["amendment"]["sha256"],'preflight_sha256':config['scope_evidence']['preflight']['sha256']}
        if document_marker(row['content'],'AIEB-NATIVE-ADMISSION-V1')!=expected:raise Rejected('Historical native review mismatch')
    elif config['schema_version'] in (3,4):
        plan=read(config['evolution_plan']);validate_plan_config(config,plan)
        if document_marker(row['content'],'AIEB-INSTALL-EVOLUTION-V1' if config['schema_version']==4 else 'AIEB-M4-EVOLUTION-V1')!=review_binding(config,plan, deployment=deployment):raise Rejected('Historical evolution review mismatch')
    else:raise Rejected('Unapproved historical schema')
    return row

def validate_successor(config, *, deployment=None, consumer_binding=None):
    deployment=Deployment.from_config(config,deployment)
    from .scope import validate_applicability
    validate_applicability(config,test=True,deployment=deployment)
    required={'schema_version','deployment_mode','legacy_migration_status','domain_id','generation','root','source_sha256','candidate_source_sha256','workspace_id','authority','scope_evidence','lanes','canary_requests','actor','review','service','revision','predecessor','genesis','ordinary_policy','evolution_plan','config_path'}
    fields(config,required,{'guidance','service_transition','control_transition','identity_contract','deployment','installation','fresh_setup','isolated_runner'})
    if 'isolated_runner' in config:
        from .isolated_runner import validate_boundary
        validate_boundary(config,deployment)
    if config['schema_version'] not in (3,4) or type(config['revision']) is not int or config['revision']<1:raise Rejected('Explicit successor required')
    if config['ordinary_policy']!={'version':1,'registration':'EXACT_MEMBER_DECISION','root_policy':'INDEPENDENT_DESKTOP_PEER','fixture_authority_for_ordinary':False}:raise Rejected('Unreviewed ordinary policy')
    configuration_path(config, deployment=deployment)
    if config.get('guidance'):verify_guidance(config['guidance'], deployment=deployment)
    pred=config['predecessor'];fields(pred,{'path','file_sha256','config_sha256','runtime_source_sha256','candidate_source_sha256','review'})
    raw=OwnedTree(Path(pred['path']).parent).read(Path(pred['path']).name);old=strict_json(raw)
    if content_sha256(raw)!=pred['file_sha256'] or digest(old)!=pred['config_sha256'] or old['source_sha256']!=pred['runtime_source_sha256'] or old['candidate_source_sha256']!=pred['candidate_source_sha256'] or old['review']!=pred['review']:raise Rejected('Predecessor changed')
    if config['config_path']==pred['path']:raise Rejected('Successor needs its own immutable config file')
    if config['revision']!=old.get('revision',0)+1:raise Rejected('Noncontiguous successor')
    for k in ('domain_id','generation','root','workspace_id','authority','scope_evidence','lanes','canary_requests','actor'):
        if config[k]!=old[k]:raise Rejected('Successor changed immutable identity/policy: '+k)
    if old.get('fresh_setup')!=config.get('fresh_setup'):raise Rejected('Fresh source authority changed')
    if old.get('installation') and old['installation']!=config.get('installation') and old['installation']['venv']==config.get('installation',{}).get('venv'):
        raise Rejected('Installed revisions cannot overwrite an existing environment')
    transition=config.get('service_transition')
    if config['service']!=old['service']:
        if not transition:raise Rejected('Explicit reviewed service transition required')
        if transition['kind']=='INSTALLED_RUNTIME':
            fields(transition,{'kind'})
            if config['schema_version']!=4:raise Rejected('Installed transition needs schema 4')
            from .installation import verify
            verify(config,consumer_binding=consumer_binding)
            immutable=set(old['service'])-{'interpreter','interpreter_sha256','program'}
            if set(config['service'])!=set(old['service']) or any(config['service'][k]!=old['service'][k] for k in immutable):
                raise Rejected('Installed transition changed unrelated service settings')
        else:
            fields(transition,{'kind','stop_evidence'})
            if transition['kind']!='PRIVATE_STDIO_AFTER_OWNED_STOP':raise Rejected('Unapproved service transition')
            expected={**old['service'],'logs':str(Path(old['service']['cwd'])/'logs')}
            if old.get('revision',0)<1 or old['service']['logs']!=str(Path(config['root'])/'logs') or config['service']!=expected:raise Rejected('Only new stdio placement may change')
            checked_path(Path(config['service']['logs']),exists=False)
    elif transition:raise Rejected('Service transition requires its exact log-location change')
    control=config.get('control_transition')
    if control:
        fields(control,{'kind','legacy_files'})
        from .fault_control import LEGACY,Journal
        if control['kind']!='RETIRE_LEGACY_FAULT_REFERENCES' or set(control['legacy_files'])!=set(LEGACY) or Journal(OwnedTree(Path(config['root']))).legacy_hashes()!=control['legacy_files']:
            raise Rejected('Exact reviewed legacy control files required')
    from .identity_upgrade import validate as validate_identity
    validate_identity(config, deployment=deployment)
    if old.get('identity_contract') and old['identity_contract']!=config.get('identity_contract'):raise Rejected('Persistent enrollment cannot change')
    if config.get('identity_contract') and not old.get('identity_contract') and config['identity_contract']['enrolled_revision']!=config['revision']:raise Rejected('Enrollment must bind its first accepted revision')
    tree=OwnedTree(Path(config['root']));g=config['genesis'];fields(g,{'path','sha256','root_identity','db_identity'})
    if g['path']!=str(tree.path('domain.json')) or g['sha256']!=content_sha256(tree.read('domain.json')) or not matches(tree.root,g['root_identity'],config.get('identity_contract')) or not matches(tree.path('state.sqlite3'),g['db_identity'],config.get('identity_contract')):raise Rejected('Genesis identity mismatch')
    if old.get('genesis',g)!=g:raise Rejected('Genesis changed between revisions')
    return old

def prepare(config,reader,*,boundary=None, deployment=None):
    deployment=Deployment.from_config(config,deployment or getattr(reader,"deployment",None))
    old=validate_successor(config, deployment=deployment);historical(old,reader, deployment=deployment)
    if config['source_sha256']!=source_identity() or config['candidate_source_sha256']!=candidate_source_identity():raise Rejected('Candidate executing bytes differ')
    tree=OwnedTree(Path(config['root']))
    with writer_probe(tree.root):
        from .maintenance_recovery import reject_ordinary
        reject_ordinary(tree)
        owner=owner_before(config,old,reader,boundary, deployment=deployment)
        reject_ordinary(tree);poll()
        before=snapshot(tree.root,config.get('identity_contract'), deployment=deployment)
        if any(r['disposition']!='COMMITTED' for r in before['tables']['effects']):raise Rejected('Unresolved effects prevent evolution')
        existing=before['tables'].get('admission_revisions',[])
        if existing:
            if existing[-1]['config_sha256']!=digest(old):raise Rejected('Predecessor is not chain tip')
        elif read(tree.path('domain.json'))['admission_sha256']!=digest(old):raise Rejected('Wrong genesis admission')
    reject_ordinary(tree);poll()
    return {'schema_version':1,'operation_id':str(uuid.uuid4()),'before_revision':old.get('revision',0),'after_revision':config['revision'],
      'before_config_sha256':digest(old),'after_config_core_sha256':digest({k:v for k,v in config.items() if k!='review'}),
      'config_path':config['config_path'],'owner_before':owner,'before':before,'before_state_manifest_sha256':digest(before),'preservation_contract':preservation_contract(config),'preservation_contract_sha256':digest(preservation_contract(config))}

def validate_plan_config(config,plan):
    from .local import canonical_uuid
    fields(plan,{'schema_version','operation_id','before_revision','after_revision','before_config_sha256','after_config_core_sha256','before','before_state_manifest_sha256','preservation_contract','preservation_contract_sha256','owner_before','config_path'})
    canonical_uuid(plan['operation_id'])
    if plan['config_path']!=config['config_path']:raise Rejected('Plan successor path changed')
    if plan['schema_version']!=1 or plan['preservation_contract']!=preservation_contract(config) or plan['preservation_contract_sha256']!=digest(preservation_contract(config)) or plan['before_state_manifest_sha256']!=digest(plan['before']):raise Rejected('Evolution plan changed')
    if plan['after_revision']!=config['revision'] or plan['before_revision']!=config['revision']-1 or plan['after_config_core_sha256']!=digest({k:v for k,v in config.items() if k!='review'}) or plan['before_config_sha256']!=config['predecessor']['config_sha256']:raise Rejected('Plan/config binding mismatch')

def review_binding(config,plan, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    pass
    result={'result':'EVOLUTION_PASS','domain_id':config['domain_id'],'generation':config['generation'],'genesis_sha256':config['genesis']['sha256'],
      'before_revision':plan['before_revision'],'before_config_sha256':plan['before_config_sha256'],
      'before_runtime_source_sha256':config['predecessor']['runtime_source_sha256'],'before_candidate_source_sha256':config['predecessor']['candidate_source_sha256'],
      'before_state_manifest_sha256':plan['before_state_manifest_sha256'],'after_revision':config['revision'],
      'after_config_core_sha256':plan['after_config_core_sha256'],'after_runtime_source_sha256':config['source_sha256'],
      'after_candidate_source_sha256':config['candidate_source_sha256'],'evolution_plan_sha256':digest(plan),
      'preservation_contract_sha256':digest(preservation_contract(config)),'authority_sha256':deployment.value["authorities"]["original"]["sha256"],'amendment_sha256':deployment.value['authorities'].get('amendment',deployment.value['authorities']['original'])['sha256']}
    if config.get('fresh_setup'):
        result.pop('amendment_sha256')
        result['fresh_setup_sha256']=digest(config['fresh_setup'])
    if config['schema_version']==4:
        i=config['installation']
        result.update(deployment_sha256=config['deployment']['sha256'],installation_sha256=digest(i),package_manifest_sha256=i['package_manifest_sha256'],release_manifest_sha256=i['release_manifest']['sha256'],wheel_sha256=i['wheel_sha256'])
    return result

def chain(root,config,db=None,*,consumer_binding=None):
    return _read_chain(root,config,db,consumer_binding,OwnedTree)

def _read_chain(root,config,db,consumer_binding,tree_for):
    if consumer_binding is not None:consumer_binding.verify(config)
    from .fresh import is_initial,creation
    if is_initial(config):
        creation(config,Deployment.from_config(config))
        owned=db is None;check=db or db_read(root)
        try:
            if check.execute("SELECT 1 FROM sqlite_master WHERE name='admission_revisions'").fetchone():raise Rejected('Committed successor forbids fresh genesis fallback')
        finally:
            if owned:check.close()
        return {digest(config):config},{}
    tree=tree_for(Path(root));owned=db is None;db=db or db_read(root)
    try:
        rows=[dict(r) for r in db.execute('SELECT * FROM admission_revisions ORDER BY revision')]
        if len(rows)!=config['revision']+1:raise Rejected('Missing/extra revision; no genesis fallback')
        previous=None;configs={};plans={}
        for i,r in enumerate(rows):
            if r['revision']!=i or r['parent_sha256']!=previous:raise Rejected('Noncontiguous admission chain')
            raw=tree.read('artifacts/'+r['config_blob_sha256']);c=strict_json(raw)
            if content_sha256(raw)!=r['config_blob_sha256'] or digest(c)!=r['config_sha256']:raise Rejected('Revision config changed')
            reviewraw=tree.read('artifacts/'+r['review_blob_sha256'])
            if content_sha256(reviewraw)!=r['review_blob_sha256'] or content_sha256(strict_json(reviewraw)['content'].encode())!=c['review']['sha256']:raise Rejected('Revision review changed')
            if i:
                planraw=tree.read('artifacts/'+r['plan_sha256']);p=strict_json(planraw)
                if content_sha256(planraw)!=r['plan_sha256']:raise Rejected('Revision plan changed')
                validate_plan_config(c,p)
                if p['before_config_sha256']!=previous:raise Rejected('Revision parent differs')
                plans[i]=p
            elif r['config_sha256']!=strict_json(tree.read('domain.json'))['admission_sha256']:raise Rejected('Chain genesis mismatch')
            configs[r['config_sha256']]=c;previous=r['config_sha256']
        if previous!=digest(config):raise Rejected('Owner config is not current revision')
        if config.get('fresh_setup'):creation(config,Deployment.from_config(config))
        return configs,plans
    except sqlite3.OperationalError as e:raise Rejected('Accepted evolution not committed') from e
    finally:
        if owned:db.close()

def recover_transaction(tree, prefix, intent):
    # Recover only our own interrupted FULL transaction, under both locks.
    journal=tree.path('state.sqlite3-journal')
    if journal.exists():
        if not tree.path(prefix+'/intent.json').exists() or read(tree.path(prefix+'/intent.json'))!=intent:raise Rejected('Unowned journal requires reconciliation')
        st=journal.stat()
        if st.st_nlink!=1 or st.st_uid!=os.getuid() or st.st_mode&0o077:raise Rejected('Unsafe rollback journal')
        recovery=sqlite3.connect(tree.path('state.sqlite3').as_uri()+'?mode=rw',uri=True)
        try:
            if recovery.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise Rejected('Interrupted transaction recovery failed')
        finally:recovery.close()

def apply(config,plan,reader,*,checkpoint=lambda _:None,test=False,boundary=None, deployment=None, _recovery_control=None, _commit_admission=None):
    deployment=Deployment.from_config(config,deployment or getattr(reader,"deployment",None))
    from .admission import document_marker
    from .local import canonical_uuid
    if test:
        if reader.production or not checked_path(Path(config['root'])).is_relative_to(deployment.path('scratch')):raise Rejected('Test evolution confined to isolated stores')
    elif not reader.production:raise Rejected('Isolated evidence cannot evolve live state')
    else:
        from .scope import service_profile_args
        expected=service_profile_args(config['service'].get('profile'),deployment=deployment)
        if not expected or reader.profile_args!=expected:raise Rejected('Actual evolution requires the existing genuine member context')
    old=validate_successor(config, deployment=deployment);validate_plan_config(config,plan);old_review=historical(old,reader, deployment=deployment);new_review=historical(config,reader, deployment=deployment)
    if config['source_sha256']!=source_identity() or config['candidate_source_sha256']!=candidate_source_identity():raise Rejected('Unaccepted executing code')
    if read(configuration_path(config, deployment=deployment))!=config:raise Rejected('Actual successor file differs before commit')
    tree=OwnedTree(Path(config['root']));op=canonical_uuid(plan['operation_id']);prefix='evolution/'+op
    intent={'plan_sha256':digest(plan),'review_sha256':config['review']['sha256'],'expected_revision':plan['before_revision'],'config_sha256':digest(config)}
    from .maintenance_recovery import HeldControl, reject_ordinary,ordinary_admission
    if _recovery_control is not None:
        if type(_recovery_control) is not HeldControl or _commit_admission is None:
            raise Rejected('Actual held recovery context and commit admission required')
        exclusion = _recovery_control.stopped(config)
    else:
        if _commit_admission is not None:raise Rejected('Commit admission requires held recovery context')
        @contextmanager
        def ordinary_exclusion():
            with tree.lock('service-control.lock'),writer_probe(tree.root):
                reject_ordinary(tree)
                yield
        exclusion = ordinary_exclusion()
    publication_admission=(lambda: ordinary_admission(tree)) if _recovery_control is None else nullcontext
    with exclusion:
        with publication_admission():
            poll();recover_transaction(tree, prefix, intent);poll()
        # Owner projection is reconciled only from the reviewed old/new bytes.
        db=db_read(tree.root)
        try:
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'admission_revisions' in tables:
                rows=[dict(r) for r in db.execute('SELECT * FROM admission_revisions ORDER BY revision')]
                if rows and rows[-1]['revision']==config['revision']:
                    from .identity_upgrade import require_enrolled
                    require_enrolled(config, deployment=deployment)
                    chain(tree.root,config,db);check_preserved(plan['before'],tree.root,db,contract=config.get('identity_contract'), deployment=deployment)
                    if not tree.path(prefix+'/intent.json').exists() or read(tree.path(prefix+'/intent.json'))!=intent:raise Rejected('Committed revision has no matching intent')
                    transition_owner(config,plan,reader,boundary,checkpoint, deployment=deployment, _admission=publication_admission)
                    result={'committed':True,'revision':config['revision'],'config_sha256':digest(config),'preserved':True}
                    with publication_admission():
                        poll();tree.write(prefix+'/result.json',canonical_json_bytes(result));poll()
                    return result
            check_preserved(plan['before'],tree.root,db,exact=True,contract=config.get('identity_contract'), deployment=deployment)
        finally:db.close()
        if owner_before(config,old,reader,boundary, deployment=deployment)!=plan['owner_before']:raise Rejected('Stopped owner changed since preparation')
        with publication_admission():
            poll()
            tree.write(prefix+'/intent.json',canonical_json_bytes(intent))
            reconcile_stopped_start(config,plan,checkpoint, deployment=deployment)
            stage_owner(config,plan, deployment=deployment);checkpoint('intent')
            from .identity_upgrade import backup_and_enroll
            backup_and_enroll(config,plan,tree,checkpoint, deployment=deployment)
            def blob(v):
                raw=canonical_json_bytes(v);h=content_sha256(raw);tree.write('artifacts/'+h,raw);return h
            old_blob,new_blob=blob(old),blob(config);old_ref,new_ref=blob(old_review),blob(new_review);plan_blob=blob(plan)
            for item in plan['before']['onboarding'].values():
                for rel,h in item['files'].items():
                    raw=tree.read('artifacts/'+h) if tree.path('artifacts/'+h).exists() else OwnedTree(Path(item['root'])).read(rel)
                    if content_sha256(raw)!=h:raise Rejected('Original onboarding blob changed')
                    tree.write('artifacts/'+h,raw)
            poll()
        checkpoint('blobs')
        db=sqlite3.connect(tree.path('state.sqlite3').as_uri()+'?mode=rw',uri=True);db.row_factory=sqlite3.Row
        try:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            check_preserved(plan['before'],tree.root,db,exact=True,contract=config.get('identity_contract'), deployment=deployment)
            if 'admission_revisions' not in tables:
                if plan['before_revision']!=0:raise Rejected('Missing ancestor chain')
                db.execute(EXTENSION)
                db.execute('INSERT INTO admission_revisions VALUES (?,?,?,?,?,?,?)',(0,None,digest(old),old_blob,old_ref,'GENESIS',now()))
            else:
                prior=[dict(r) for r in db.execute('SELECT * FROM admission_revisions ORDER BY revision')]
                if prior!=plan['before']['tables'].get('admission_revisions'):raise Rejected('Unrelated extension state')
            db.execute('INSERT INTO admission_revisions VALUES (?,?,?,?,?,?,?)',(config['revision'],digest(old),digest(config),new_blob,new_ref,plan_blob,now()))
            db.execute('INSERT INTO events(at,kind,key,data) VALUES (?,?,?,?)',(now(),'ADMISSION_EVOLVED',op,canonical_json_bytes(intent).decode()))
            for key,item in plan['before']['onboarding'].items():
                db.execute('INSERT INTO events(at,kind,key,data) VALUES (?,?,?,?)',(now(),'ONBOARDING_ORIGIN_BOUND',key,canonical_json_bytes(item).decode()))
            check_preserved(plan['before'],tree.root,db,contract=config.get('identity_contract'), deployment=deployment);checkpoint('transaction')
            # No native/OS wait inside the final cancellation lock. Recheck the
            # actual transaction under that lock, then commit this same intent.
            with (_commit_admission() if _commit_admission is not None else publication_admission()):
                poll()
                check_preserved(plan['before'],tree.root,db,contract=config.get('identity_contract'), deployment=deployment)
                poll();db.commit();poll()
            checkpoint('commit')
        except BaseException:db.rollback();raise
        finally:db.close()
        from .identity_upgrade import require_enrolled
        require_enrolled(config, deployment=deployment)
        transition_owner(config,plan,reader,boundary,checkpoint, deployment=deployment, _admission=publication_admission)
        result={'committed':True,'revision':config['revision'],'config_sha256':digest(config),'preserved':True}
        checkpoint('result')
        with publication_admission():
            poll();tree.write(prefix+'/result.json',canonical_json_bytes(result));poll()
        return result

def inspect(config, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    validate_successor(config, deployment=deployment);configs,plans=chain(config['root'],config)
    return {'domain_id':config['domain_id'],'generation':config['generation'],'revision':config['revision'],'config_sha256':digest(config),'genesis_sha256':config['genesis']['sha256'],'read_only':True}


def stopped_boundary(config,reader,boundary, *, deployment=None):
    deployment=Deployment.from_config(config,deployment or getattr(reader,"deployment",None))
    from .lifecycle import NativeLaunchctl
    boundary=boundary or platform.boundary(config)
    if bool(boundary.production)!=bool(reader.production):raise Rejected('Lifecycle/evidence boundary mismatch')
    from .health import CURRENT
    poll()
    status=boundary.call('print',platform.label(config),**({'timeout':remaining(15)} if CURRENT.get() is not None and boundary.production else {}))
    poll()
    if status.get('absent') is not True:raise Rejected('Owned service must be conclusively stopped before source evolution')

def owner_before(config,old,reader,boundary, *, deployment=None):
    deployment=Deployment.from_config(config,deployment or getattr(reader,"deployment",None))
    tree=OwnedTree(Path(config['root']));label=platform.label(config)
    path=Path(config['service']['launchagents'])/platform.filename(config)
    if not tree.path('service-owner.json').exists():
        if path.exists():raise Rejected('Foreign plist collision')
        if config.get('service_transition'):raise Rejected('Owned predecessor required for stdio transition')
        return None
    owner=read(tree.path('service-owner.json'))
    from .lifecycle import removal_record
    removed=removal_record(tree,owner)
    if removed:
        if removed[1] is None or path.exists():raise Rejected('Unfinished/conflicting removal before evolution')
        raw=bytes.fromhex(removed[0]['plist_hex'])
    else:raw=OwnedTree(path.parent).read(path.name)
    if (owner.get('domain_id'),matches(tree.root,owner.get('root_identity'),config.get('identity_contract')),owner.get('label'),owner.get('config_sha256'),owner.get('revision',0),owner.get('plist'))!=(config['domain_id'],True,label,digest(old),old.get('revision',0),str(path)) or content_sha256(raw)!=owner.get('plist_sha256'):raise Rejected('Foreign or changed service owner')
    controls=sorted(tree.path('control').glob('*-intent.json')) if tree.path('control').exists() else []
    stopped_start=None
    if controls:
        i=read(controls[-1]);r=tree.path('control/'+str(i['sequence']).zfill(8)+'-result.json')
        if not r.exists():
            stopped_start=validate_stopped_start(config,old,owner,i, deployment=deployment)
        elif read(r).get('sequence')!=i['sequence']:raise Rejected('Unresolved service control before evolution')
        elif config.get('service_transition',{}).get('kind')=='PRIVATE_STDIO_AFTER_OWNED_STOP':
            stopped_start=validate_stopped_start(config,old,owner,i, deployment=deployment)
            plan=read(config['evolution_plan']);validate_plan_config(config,plan)
            if read(r)!=stopped_start_result(config,plan,stopped_start):raise Rejected('Unrelated controller result cannot authorize stdio transition')
    if config.get('service_transition',{}).get('kind')=='PRIVATE_STDIO_AFTER_OWNED_STOP' and stopped_start is None:raise Rejected('Reviewed pending start required for stdio transition')
    stopped_boundary(config,reader,boundary, deployment=deployment)
    return {'owner':owner,'plist_hex':raw.hex(),**({'removed':True} if removed else {}),**({'stopped_start':stopped_start} if stopped_start else {})}


def validate_stopped_start(config,old,owner,intent, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    transition=config.get('service_transition')
    if not transition:raise Rejected('Unresolved service control before evolution')
    ref=transition['stop_evidence'];fields(ref,{'path','sha256'})
    root=checked_path(Path(config['root']));system=root.parent if root.is_relative_to(deployment.path('scratch')) else deployment.path('system')
    path=checked_path(Path(ref['path']))
    if not path.is_relative_to(system/deployment.value['legacy_config_relative']):raise Rejected('Stop evidence outside reviewed deployment')
    raw=OwnedTree(path.parent).read(path.name)
    if content_sha256(raw)!=ref['sha256']:raise Rejected('Owned-stop evidence changed')
    evidence=strict_json(raw)
    if (intent.get('operation'),intent.get('label'),intent.get('config_sha256'),intent.get('revision'))!=('bootstrap',owner['label'],digest(old),old['revision']):raise Rejected('Pending start is not the reviewed predecessor')
    if type(intent.get('sequence')) is not int or intent['sequence']<1:raise Rejected('Invalid start sequence')
    if evidence.get('kind')!='EXACT_OWNED_SAFETY_STOP' or evidence.get('label')!=owner['label'] or evidence.get('pending_bootstrap_intent_preserved')!=intent or evidence.get('control_history_rewritten') is not False:raise Rejected('Owned-stop evidence does not bind pending start')
    before=evidence.get('before',{});after=evidence.get('after',{})
    if before.get('returncode')!=0 or before.get('pid') is not None or before.get('absent') is not False or evidence.get('effect',{}).get('returncode')!=0 or after.get('absent') is not True or after.get('pid') is not None or after.get('returncode') in (None,0):raise Rejected('Stop outcome is not conclusive')
    tree=OwnedTree(root);rel='control/'+str(intent['sequence']).zfill(8)+'-intent.json'
    raw=tree.read(rel)
    if strict_json(raw)!=intent:raise Rejected('Original pending intent differs')
    return {'intent':intent,'intent_sha256':content_sha256(raw),'stop_evidence':ref}


def stopped_start_result(config,plan,record):
    pending=record['intent']
    return {'sequence':pending['sequence'],'operation':'bootstrap','confirmed':False,
      'disposition':'SUPERSEDED_BY_OWNED_STOP','label':pending['label'],
      'original_intent_sha256':record['intent_sha256'],'stop_evidence_sha256':record['stop_evidence']['sha256'],
      'evolution_plan_sha256':digest(plan),'reviewed_successor_revision':config['revision']}


def reconcile_stopped_start(config,plan,checkpoint, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    prior=plan['owner_before']
    if not prior or not prior.get('stopped_start'):return
    record=prior['stopped_start'];pending=record['intent'];tree=OwnedTree(Path(config['root']))
    if validate_stopped_start(config,read(config['predecessor']['path']),prior['owner'],pending, deployment=deployment)!=record:raise Rejected('Stopped start binding changed')
    tree.write('control/'+str(pending['sequence']).zfill(8)+'-result.json',canonical_json_bytes(stopped_start_result(config,plan,record)))
    checkpoint('stopped-start-result')

def stage_owner(config,plan, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    import plistlib
    tree=OwnedTree(Path(config['root']));prior=plan['owner_before']
    if prior is None:
        if tree.path('service-owner.json').exists():raise Rejected('Unexpected service during evolution')
        return
    old=prior['owner'];path=Path(old['plist']);pt=OwnedTree(path.parent)
    original=bytes.fromhex(prior['plist_hex']);plist=platform.decode(config,original)
    # The accepted config is the file adjacent to its immutable plan.
    configpath=str(configuration_path(config, deployment=deployment))
    if read(Path(configpath))!=config:raise Rejected('Successor config projection differs')
    from .installation import argv as service_argv
    plist['ProgramArguments']=service_argv(config,configpath)
    if config.get('service_transition'):
        from .lifecycle import prepare_logs
        prepare_logs(config['service'])
        plist['StandardOutPath']=str(Path(config['service']['logs'])/'stdout.log')
        plist['StandardErrorPath']=str(Path(config['service']['logs'])/'stderr.log')
    raw=platform.encode(config,plist);new={**old,'config_sha256':digest(config),'revision':config['revision'],'plist_sha256':content_sha256(raw)}
    prefix='evolution/'+plan['operation_id']+'/service'
    intent={'before':prior,'after_owner':new,'after_plist_hex':raw.hex()}
    tree.write(prefix+'/intent.json',canonical_json_bytes(intent))
    tree.write(prefix+'/owner-before.json',canonical_json_bytes(old));tree.write(prefix+'/plist-before.plist',original)
    return old,new,path,original,raw,prefix

def transition_owner(config,plan,reader,boundary,checkpoint, *, deployment=None,_admission=nullcontext):
    deployment=Deployment.from_config(config,deployment or getattr(reader,"deployment",None))
    with _admission():
        poll();staged=stage_owner(config,plan, deployment=deployment);poll()
    if staged is None:return
    stopped_boundary(config,reader,boundary, deployment=deployment)
    with _admission():
        poll()
        old,new,path,original,raw,prefix=staged
        tree=OwnedTree(Path(config['root']));pt=OwnedTree(path.parent);prior=plan['owner_before']
        if read(tree.path('service-owner.json')) not in (old,new):raise Rejected('Unrelated owner must not be replaced')
        reconcile_stopped_start(config,plan,checkpoint, deployment=deployment)
        if prior.get('removed'):
            from .lifecycle import removal_record,removal_result
            if path.exists() or not removal_record(tree,old) or removal_record(tree,old)[1] is None:raise Rejected('Removed owner provenance changed')
            p='uninstall/'+digest(new)
            tree.write(p+'/intent.json',canonical_json_bytes({'owner':new,'plist_hex':raw.hex(),'operation':'REMOVE_OWNED_PLIST'}))
            tree.write(p+'/result.json',canonical_json_bytes(removal_result(new)))
            tree.write('service-owner.json',canonical_json_bytes(new),replace=True);checkpoint('owner-projection')
            tree.write(prefix+'/result.json',canonical_json_bytes({'transitioned':True,'revision':config['revision'],'removed':True}));return
        if pt.read(path.name) not in (original,raw):raise Rejected('Unrelated plist must not be replaced')
        checkpoint('owner-intent');pt.write(path.name,raw,replace=True);checkpoint('owner-plist')
        tree.write('service-owner.json',canonical_json_bytes(new),replace=True);checkpoint('owner-projection')
        tree.write(prefix+'/result.json',canonical_json_bytes({'transitioned':True,'revision':config['revision']}))
        poll()


def configuration_path(config,system=None, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    path=checked_path(Path(config['config_path']),exists=False)
    from .fresh import is_initial
    if is_initial(config):
        if path.name!='config-v0.json' or not path.is_relative_to(deployment.path('config_root')):raise Rejected('Foreign fresh config path')
        return path
    root=checked_path(Path(config['root']))
    system=Path(system) if system else (root.parent if root.is_relative_to(deployment.path('scratch')) else deployment.path('system'))
    allowed=deployment.path('config_root') if config['schema_version']==4 else (system/deployment.value['legacy_config_relative'] if system!=deployment.path('system') else deployment.path('legacy_config_root'))
    if not path.is_relative_to(allowed) or path.name!='config-v'+str(config['revision'])+'.json':raise Rejected('Exact reviewed immutable successor path required')
    if Path(config['evolution_plan']).parent!=path.parent:raise Rejected('Plan must belong to successor package')
    return path

def verify_guidance(ref, *, deployment=None):
    fields(ref,{'path','sha256'})
    raw=OwnedTree(Path(ref['path']).parent).read(Path(ref['path']).name)
    if content_sha256(raw)!=ref['sha256']:raise Rejected('Guidance contract changed')
    contract=strict_json(raw);raw=OwnedTree(deployment.path('system')).read('AGENTS.md')
    if contract.get('schema_version') not in (1,2):raise Rejected('Unknown guidance contract')
    start=contract['begin_marker'].encode();end=contract['end_marker'].encode()
    # Coordinator and task forms are separately reviewed byte identities. No
    # stripping, marker repair or general whitespace normalization is allowed.
    if not raw.count(start) and not raw.count(end):
        if contract['schema_version']!=2 or content_sha256(raw)!=contract['coordinator_sha256']:raise Rejected('Unreviewed coordinator guidance bytes')
        return {'project_guidance_verified':True,'managed_block':'ABSENT_EXACT_COORDINATOR_FORM','full_file_sha256':content_sha256(raw)}
    if raw.count(start)!=1 or raw.count(end)!=1:raise Rejected('Ambiguous managed guidance boundary')
    if raw.index(start)>=raw.index(end):raise Rejected('Reversed managed guidance boundary')
    prefix,rest=raw.split(start);managed,suffix=rest.split(end)
    if not managed.strip() or digest_bytes(prefix)!=contract['project_prefix_sha256'] or digest_bytes(suffix)!=contract['suffix_sha256']:raise Rejected('Project-owned guidance changed')
    return {'project_guidance_verified':True,'managed_block':'OBSERVED_NOT_FROZEN','full_file_sha256':content_sha256(raw)}

def digest_bytes(raw):return content_sha256(raw)

def preserved_submission(permit,operation,intent):
    configs,plans=chain(permit.config['root'],permit.config)
    sha=intent['config_sha256'];ancestor=configs.get(sha)
    if not ancestor or sha==permit.sha:raise Rejected('Expected accepted ancestor submission')
    plan=plans.get(ancestor.get('revision',0)+1)
    if not plan or plan['before_config_sha256']!=sha:raise Rejected('Missing immediate ancestor boundary')
    tree=OwnedTree(Path(permit.config['root']));key=operation['operation_id'];rel='submissions/'+key
    if intent['input_sha256']!=digest(operation):raise Rejected('Changed predecessor submission')
    for name in ('intent.json','operation-result.json','result.json'):
        raw=tree.read(rel+'/'+name)
        if plan['before']['files'].get(str(tree.path(rel+'/'+name)))!=content_sha256(raw):raise Rejected('Submission not completed at its accepted ancestor boundary')
    command={'input_sha256':digest(operation),'operation':operation['operation']}
    events=plan['before']['tables']['events']
    if not any(e['kind']=='NATIVE_COMMAND' and e['key']==key and strict_json(e['data'].encode())==command for e in events):raise Rejected('Ancestor command membership missing')
    raw=tree.read(rel+'/operation-result.json')
    if not any(e['kind']=='NATIVE_RESULT' and e['key']==key and strict_json(e['data'].encode())=={'sha256':content_sha256(raw)} for e in events):raise Rejected('Ancestor result membership missing')
    result=read(tree.path(rel+'/result.json'))
    if 'operation_result_sha256' in result:
        h=result['operation_result_sha256']
        if not isinstance(h,str) or len(h)!=64 or any(c not in '0123456789abcdef' for c in h):raise Rejected('Ancestor observation identity invalid')
        path=rel+'/observations/'+h+'.json';raw=tree.read(path)
        if content_sha256(raw)!=h or plan['before']['files'].get(str(tree.path(path)))!=h:raise Rejected('Observation absent from exact accepted ancestor boundary')
        if not any(e['kind']=='NATIVE_RESULT' and e['key']==key and strict_json(e['data'].encode())=={'sha256':h} for e in events):raise Rejected('Ancestor observation membership missing')
    if result['operation_id']!=key or result['result']!=strict_json(raw):raise Rejected('Ancestor result projection differs')
    return result
