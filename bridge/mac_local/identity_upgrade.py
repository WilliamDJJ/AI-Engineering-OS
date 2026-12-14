"""One reviewed current enrollment; original legacy observations remain immutable."""
from pathlib import Path
from contextlib import closing
import os,sqlite3,time
from .local import Rejected,strict_json,fields
from .fs_identity import persistent,runtime,matches
from .protocol.rendering import canonical_json_bytes,content_sha256

from .deployment import Deployment

def validate(config, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    c=config.get('identity_contract')
    if c is None:return
    fields(c,{'schema','kind','authority_sha256','domain_id','generation','enrolled_revision','genesis_sha256','baseline_sha256','objects'})
    if c['schema']!=1 or c['kind']!='CURRENT_APFS_ENROLLMENT' or c['authority_sha256']!=deployment.value['authorities']['enrollment']['sha256'] or (c['domain_id'],c['generation'],c['genesis_sha256'])!=(config['domain_id'],config['generation'],config['genesis']['sha256']):raise Rejected('Unapproved identity enrollment')
    if c['enrolled_revision']>config['revision']:raise Rejected('Future identity enrollment')
    from .domain import OwnedTree
    authority=Path(deployment.value['authorities']['enrollment']['path'])
    if content_sha256(authority.read_bytes())!=deployment.value['authorities']['enrollment']['sha256']:raise Rejected('Enrollment authority bytes changed')
    root=Path(config['root']);required={str(root),str(root/'state.sqlite3'),str(root/'runner.lock')}
    system=root.parent if root.is_relative_to(deployment.path('scratch')) else deployment.path('system')
    required.add(str(system))
    for lane in config['lanes']:
        required.add(lane['root'])
        if lane.get('idea_root'):required.add(lane['idea_root'])
    if set(c['objects'])!=required:raise Rejected('Enrollment objects must be exact approved domain/system/lane paths')
    for path,e in c['objects'].items():
        fields(e,{'persistent','legacy','enrollment_runtime'})
        if not e['legacy'] or persistent(Path(path))!=e['persistent']:raise Rejected('Enrolled APFS object changed: '+path)
        if e['persistent']['file_id']!=e['enrollment_runtime'][1]:raise Rejected('Enrollment FD identity mismatch')
    record=root/'identity-v1.json'
    if record.exists() and strict_json(OwnedTree(root).read(record.name))!=c:raise Rejected('Different/corrupt identity enrollment')

def require_enrolled(config, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    c=config.get('identity_contract')
    if c is None:return {}
    validate(config,deployment=deployment)
    from .domain import OwnedTree
    from .evolution import db_read,digest,validate_plan_config
    tree=OwnedTree(Path(config['root']))
    if not tree.path('identity-v1.json').exists():raise Rejected('Identity enrollment incomplete; no business admission')
    raw=tree.read('identity-v1.json')
    if raw!=canonical_json_bytes(c):raise Rejected('Identity enrollment incomplete or changed; no business admission')
    db=db_read(tree.root)
    try:
        row=db.execute('SELECT * FROM admission_revisions WHERE revision=?',(c['enrolled_revision'],)).fetchone()
        if row is None:raise Rejected('Enrollment admission not committed')
    except sqlite3.OperationalError as e:raise Rejected('Enrollment admission not committed') from e
    finally:db.close()
    witnesses={'identity-v1.json':content_sha256(raw)}
    values=[]
    for key in ('config_blob_sha256','plan_sha256'):
        name='artifacts/'+row[key];raw=tree.read(name)
        if content_sha256(raw)!=row[key]:raise Rejected('Enrollment commit artifact changed')
        witnesses[name]=row[key];values.append(strict_json(raw))
    accepted,plan=values
    if digest(accepted)!=row['config_sha256'] or accepted.get('identity_contract')!=c or plan['before_state_manifest_sha256']!=c['baseline_sha256']:raise Rejected('Enrollment commit/backup boundary differs')
    validate_plan_config(accepted,plan)
    backup='evolution/'+plan['operation_id']+'/identity-backup.sqlite3'
    raw=tree.read(backup);receipt=tree.read(backup+'.json')
    if receipt!=canonical_json_bytes({'sha256':content_sha256(raw),'before_sha256':c['baseline_sha256']}):raise Rejected('Enrollment backup completion evidence changed')
    witnesses[backup]=content_sha256(raw);witnesses[backup+'.json']=content_sha256(receipt)
    if config['revision']>c['enrolled_revision']:witnesses.update(completion(accepted))
    return witnesses


def completion(config):
    """Business/start admission waits for the complete owned projection too."""
    if not config.get('identity_contract'):return {}
    from .evolution import read,digest,validate_plan_config
    from .domain import OwnedTree
    plan=read(config['evolution_plan']);validate_plan_config(config,plan)
    tree=OwnedTree(Path(config['root']));name='evolution/'+plan['operation_id']+'/result.json'
    expected={'committed':True,'revision':config['revision'],'config_sha256':digest(config),'preserved':True}
    if not tree.path(name).exists() or tree.read(name)!=canonical_json_bytes(expected):raise Rejected('Evolution projection/result incomplete; business/start admission closed')
    return {name:content_sha256(canonical_json_bytes(expected))}

def committed(root, *, deployment=None):
    """Read-only historical verification compatibility, bound to the chain tip."""
    from .evolution import db_read,read,digest
    root=Path(root);p=root/'identity-v1.json'
    if not p.exists():return None
    c=read(p);db=db_read(root)
    try:r=db.execute('SELECT config_blob_sha256 FROM admission_revisions ORDER BY revision DESC LIMIT 1').fetchone()
    finally:db.close()
    raw=(root/'artifacts'/r[0]).read_bytes()
    if content_sha256(raw)!=r[0]:raise Rejected('Admission artifact changed')
    cfg=strict_json(raw)
    if cfg.get('identity_contract')!=c:raise Rejected('Enrollment not committed to current admission')
    validate(cfg,deployment=deployment);return c

def build(config,before,legacy,*,system_root, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    """Read-only proposal pinned to a stopped baseline, never live conversion."""
    root=Path(config['root']);objects={}
    def add(path,old):
        p=Path(path);new=persistent(p);current=runtime(p)
        # Section5 enrollment permits only the observed device-number gap.
        if isinstance(old,list) and (len(old)!=2 or old[1]!=new['file_id']):raise Rejected('Replacement contradicts historical object')
        if isinstance(old,dict) and old!=new:raise Rejected('Prior persistent identity differs')
        e=objects.setdefault(str(p),{'persistent':new,'legacy':[],'enrollment_runtime':current})
        if old not in e['legacy']:e['legacy'].append(old)
    for k,p in [('root_identity',root),('db_identity',root/'state.sqlite3'),('lock_identity',root/'runner.lock')]:add(p,legacy[k])
    add(system_root,runtime(Path(system_root)))
    for row in before['tables']['projects']:
        data=strict_json(row['data'].encode());add(data['root'],data['root_identity'])
        if data.get('promotion'):add(data['promotion']['idea_root'],data['promotion']['idea_identity'])
    for lane in config['lanes']:
        if lane.get('idea_root') and lane['idea_root'] not in objects:add(lane['idea_root'],runtime(Path(lane['idea_root'])))
    from .evolution import digest
    return {'schema':1,'kind':'CURRENT_APFS_ENROLLMENT','authority_sha256':deployment.value['authorities']['enrollment']['sha256'],'domain_id':config['domain_id'],'generation':config['generation'],
        'enrolled_revision':config['revision'],'genesis_sha256':config['genesis']['sha256'],'baseline_sha256':digest(before),'objects':objects}

def backup_and_enroll(config,plan,tree,checkpoint, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    """Called ONLY inside reviewed evolution's existing control/writer locks."""
    c=config.get('identity_contract')
    if not c:return
    validate(config,deployment=deployment)
    if plan['before_revision']>=c['enrolled_revision']:
        require_enrolled(config, deployment=deployment);return
    validate_relations(config,plan['before'], deployment=deployment)
    if c['baseline_sha256']!=plan['before_state_manifest_sha256']:raise Rejected('Enrollment stopped baseline changed')
    root=tree.root;dest='evolution/'+plan['operation_id']+'/identity-backup.sqlite3'
    path=tree.path(dest);tree.mkdir(str(Path(dest).parent))
    # SQLite backup API includes committed WAL pages. Do not delete sidecars or
    # freeze future database bytes. Partial owned backup is resumable before its
    # immutable completion receipt; source is always the original checked DB.
    receipt=tree.path(dest+'.json')
    from .evolution import check_preserved,digest,db_read
    if not receipt.exists():
        if path.exists():
            st=path.lstat()
            if path.is_symlink() or st.st_uid!=os.getuid() or st.st_nlink!=1:raise Rejected('Unsafe partial backup')
        else:
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
        before=runtime(root/'state.sqlite3')
        with closing(db_read(root)) as source,closing(sqlite3.connect(path)) as target:
            deadline=time.monotonic()+10
            def progress(status,remaining,total):
                if time.monotonic()>=deadline:raise Rejected('Consistent backup deadline exceeded; same owned operation may reenter')
            source.backup(target,pages=256,progress=progress,sleep=0.01);checkpoint('identity-backup-copy')
            with closing(target.cursor()) as cursor:
                if cursor.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise Rejected('Backup integrity failure')
        if runtime(root/'state.sqlite3')!=before:raise Rejected('Source replaced during backup')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
        tree.sync_dir(path.parent)
        tree.write(dest+'.json',canonical_json_bytes({'sha256':content_sha256(path.read_bytes()),'before_sha256':plan['before_state_manifest_sha256']}));checkpoint('identity-backup-receipt')
    saved=strict_json(receipt.read_bytes())
    if saved!={'sha256':content_sha256(path.read_bytes()),'before_sha256':plan['before_state_manifest_sha256']}:raise Rejected('Backup receipt mismatch')
    db=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True);db.row_factory=sqlite3.Row
    try:
        for name,rows in plan['before']['tables'].items():
            order='seq' if name=='events' else 'revision' if name=='admission_revisions' else 'id' if name=='requests' else 'key'
            if [dict(r) for r in db.execute('SELECT * FROM '+name+' ORDER BY '+order)]!=rows:raise Rejected('Backup history differs')
    finally:db.close()
    tree.write('identity-v1.json',canonical_json_bytes(c));checkpoint('identity-enrollment')


def validate_relations(config,before, *, deployment=None):
    deployment=Deployment.from_config(config,deployment)
    """Enrollment accepts the checked completed domain, not a recovery/reset."""
    tables=before['tables'];projects={r['key']:strict_json(r['data'].encode()) for r in tables['projects']}
    requests={r['id']:r for r in tables['requests']}
    if set(projects)!={lane['key'] for lane in config['lanes']}:raise Rejected('Enrollment registered projects differ')
    for row in requests.values():
        data=strict_json(row['data'].encode())
        if row['phase']!='COMPLETED' or data['project_key'] not in projects or data['envelope']!={'domain_id':config['domain_id'],'generation':config['generation']}:raise Rejected('Enrollment request relation/state differs')
    for row in tables['effects']:
        if row['disposition']!='COMMITTED' or row['key'].split(':',1)[0] not in set(projects)|set(requests):raise Rejected('Enrollment effect relation/unresolved outcome')
    seq=[r['seq'] for r in tables['events']]
    if seq!=list(range(1,len(seq)+1)):raise Rejected('Enrollment event continuity differs')
