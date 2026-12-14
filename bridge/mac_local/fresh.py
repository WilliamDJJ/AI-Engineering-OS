"""Explicit fresh installed admission. No discovery writes, auto-adoption or live mocks."""
from pathlib import Path
import copy
import os
from .local import Rejected,fields,canonical_uuid,strict_json
from .domain import OwnedTree,checked_path,source_identity,candidate_source_identity
from .deployment import Deployment
from .admission import digest,document_marker
from .protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha

POLICY={'version':1,'registration':'EXACT_MEMBER_DECISION','root_policy':'INDEPENDENT_DESKTOP_PEER','fixture_authority_for_ordinary':False}


def is_initial(c):return c.get('fresh_setup') is not None and c.get('revision')==0


def contract(spec):
    fields(spec,{'schema','domain_id','deployment','service','authority_decision','service_install'})
    if spec['schema']!=1 or type(spec['service_install']) is not bool:raise Rejected('Fresh input schema/explicit service choice required')
    canonical_uuid(spec['domain_id'])
    return {'action':'ADMIT_NEW_EMPTY_NATIVE_DOMAIN','input_sha256':digest({k:v for k,v in spec.items() if k!='authority_decision'}),
            'domain_id':spec['domain_id'],'service_install':spec['service_install'],
            'business_publication':False,'business_execution':False,'old_state_import':False}


def prepare(spec,output,installation):
    """Local proposal only. The input supplies exact existing IDs and authority."""
    binding=contract(spec);dep=Deployment.load(spec['deployment']['path'])
    if dep.sha!=spec['deployment']['sha256'] or dep.test:raise Rejected('Explicit native deployment binding required')
    for k in dep.value['authorities']:dep.authority(k)
    if set(dep.value['authorities'])!={'original'} or dep.value['fixture_policy']!={}:raise Rejected('Fresh route cannot borrow fixture/enrollment authority')
    root=checked_path(dep.path('state'),exists=False)
    if root.exists():raise Rejected('Fresh target must be absent; never import existing state')
    output=checked_path(Path(output),exists=False)
    if output.name!='config-v0.json' or not output.is_relative_to(dep.path('config_root')):raise Rejected('Exact fresh config path required')
    for key in ('system','desktop','incubator','operation_root','config_root'):
        checked_path(dep.path(key))
    if root==dep.path('system') or root.is_relative_to(dep.path('desktop')) or output.is_relative_to(root):raise Rejected('State/config/project scopes must be disjoint')
    if not dep.value['profile'] or spec['service'].get('profile')!=dep.value['profile']:raise Rejected('Approved configured auth required')
    if spec['service']['interpreter']!=installation['interpreter']:raise Rejected('Use recorded copied interpreter')
    c={'schema_version':4,'revision':0,'domain_id':spec['domain_id'],'generation':1,'root':str(root),
       'source_sha256':source_identity(),'candidate_source_sha256':candidate_source_identity(),
       'workspace_id':dep.binding('workspace'),'authority':dep.authority('original'),'scope_evidence':{'source':dep.authority('original')},
       'lanes':[],'canary_requests':[],'actor':{'id':dep.binding('human'),'type':'member'},'review':None,
       'deployment_mode':'NATIVE_LINUX_NEW_REQUESTS' if dep.value['mode']=='NATIVE_LINUX' else 'NATIVE_MAC_NEW_REQUESTS','legacy_migration_status':'NOT_APPLICABLE_TO_CURRENT_LINUX_DEPLOYMENT' if dep.value['mode']=='NATIVE_LINUX' else 'NOT_APPLICABLE_TO_CURRENT_MAC_DEPLOYMENT',
       'service':spec['service'],'ordinary_policy':POLICY,'config_path':str(output),'deployment':spec['deployment'],
       'installation':installation,'fresh_setup':{'schema':1,'genesis_config':str(output),'contract':binding,'authority_decision':spec['authority_decision']}}
    validate_config(c,dep)
    from .installation import verify
    verify(c)
    OwnedTree(output.parent).write(output.name,encode(c))
    return {'config':str(output),'config_core_sha256':digest({k:v for k,v in c.items() if k!='review'}),
            'required_marker':'AIEB-FRESH-ADMISSION-V1','required_binding':review_binding(c),'review':None,'effects':0}


def validate_config(c,dep):
    if c['schema_version']!=4 or c['revision']!=0 or c['generation']!=1 or c['ordinary_policy']!=POLICY:
        raise Rejected('Fresh genesis contract differs')
    if c['lanes'] or c['canary_requests'] or set(dep.value['authorities'])!={'original'} or dep.value['fixture_policy']!={}:
        raise Rejected('Fresh genesis has no business reservations or imported authority')
    fields(c['fresh_setup'],{'schema','genesis_config','contract','authority_decision'})
    if c['fresh_setup']['genesis_config']!=c['config_path']:raise Rejected('Fresh genesis configuration path changed')
    setup=c['fresh_setup'];b=setup['contract'];fields(b,{'action','input_sha256','domain_id','service_install','business_publication','business_execution','old_state_import'})
    if setup['schema']!=1 or b['action']!='ADMIT_NEW_EMPTY_NATIVE_DOMAIN' or b['domain_id']!=c['domain_id'] or any(b[k] is not False for k in ('business_publication','business_execution','old_state_import')) or type(b['service_install']) is not bool:
        raise Rejected('Fresh authority scope differs')
    expected=contract({'schema':1,'domain_id':c['domain_id'],'deployment':c['deployment'],'service':c['service'],
                       'authority_decision':setup['authority_decision'],'service_install':b['service_install']})
    if b!=expected:raise Rejected('Fresh input contract changed')
    path=checked_path(Path(c['config_path']),exists=False)
    if path.name!='config-v0.json' or not path.is_relative_to(dep.path('config_root')):raise Rejected('Foreign fresh config')
    if c['scope_evidence']!={'source':dep.authority('original')}:raise Rejected('Fresh source differs')
    return c


def review_binding(c):
    return {'result':'FRESH_ADMISSION_PASS','config_core_sha256':digest({k:v for k,v in c.items() if k!='review'}),
            'domain_id':c['domain_id'],'generation':c['generation'],'source_sha256':c['source_sha256'],
            'installation_sha256':digest(c['installation']),'deployment_sha256':c['deployment']['sha256'],
            'authority_sha256':c['authority']['sha256'],'required_native_checks':['exact-entry','single-writer','existing-project-access','normal-stop-restart','human-login-reboot','continuous-health-1800s']}


def verify_authority(permit):
    setup=permit.config['fresh_setup']
    content=permit._comment(setup['authority_decision'],permit.deployment.binding('human'),'member')
    if document_marker(content,'AIEB-SETUP-AUTHORITY-V1')!=setup['contract']:raise Rejected('Actual human fresh source decision required')


def creation_tree(c):return OwnedTree(Path(c['config_path']).parent)


def creation(c,dep,*,include_db=True):
    """Persistent opened-object proof; no DB byte freeze or automatic enrollment."""
    current=c
    # Read the exact immutable predecessor chain, never infer a new baseline.
    while not is_initial(c):
        ref=c['predecessor'];p=checked_path(Path(ref['path']));raw=OwnedTree(p.parent).read(p.name);prior=strict_json(raw)
        if sha(raw)!=ref['file_sha256'] or digest(prior)!=ref['config_sha256'] or prior['revision']!=c['revision']-1:raise Rejected('Fresh predecessor identity changed')
        c=prior
    if c['config_path']!=current['fresh_setup']['genesis_config'] or c['fresh_setup']!=current['fresh_setup']:raise Rejected('Foreign fresh creation lineage')
    tree=creation_tree(c);intent=strict_json(tree.read('creation-intent.json'));value=strict_json(tree.read('creation-result.json'))
    if intent!={'config_sha256':digest(c),'root':c['root'],'domain_id':c['domain_id'],'state':'ABSENT_BEFORE_CREATE'} or value['intent_sha256']!=digest(intent):raise Rejected('Creation binding differs')
    root=OwnedTree(Path(c['root']))
    required=[root.root,root.path('runner.lock'),root.path('state.sqlite3')]
    if set(value['objects'])!={str(p) for p in required}:raise Rejected('Incomplete creation identities')
    for p in required:
        if not include_db and p.name=='state.sqlite3':continue
        if dep.identity(p)!=value['objects'][str(p)]:raise Rejected('Fresh persistent object replaced')
    if sha(root.read('domain.json'))!=value['genesis_sha256']:raise Rejected('Fresh genesis changed')
    return value


def complete_creation(domain):
    c=domain.admission.config;tree=creation_tree(c);intent=strict_json(tree.read('creation-intent.json'))
    if intent['config_sha256']!=digest(c):raise Rejected('Creation intent changed')
    value={'intent_sha256':digest(intent),'genesis_sha256':sha(domain.tree.read('domain.json')),
           'objects':{str(p):domain.deployment.identity(p) for p in (domain.tree.root,domain.tree.path('runner.lock'),domain.tree.path('state.sqlite3'))}}
    tree.write('creation-result.json',encode(value))


def validate(path,*,reader=None,layout=None):
    from .admission import load_admission
    permit=load_admission(path,reader=reader,layout=layout)
    if not is_initial(permit.config):raise Rejected('Fresh entry requires reviewed revision zero')
    from .lifecycle import service_settings
    service_settings(permit)
    return permit


def admit(path,*,reader=None,layout=None,checkpoint=lambda _:None):
    permit=validate(path,reader=reader,layout=layout);c=permit.config;tree=creation_tree(c)
    from .scope import task_context
    if not permit.test and task_context():raise Rejected('Only genuine coordinator may admit a fresh native domain')
    with tree.lock('creation.lock'):
        intent={'config_sha256':permit.sha,'root':c['root'],'domain_id':c['domain_id'],'state':'ABSENT_BEFORE_CREATE'}
        if tree.path('creation-result.json').exists():
            creation(c,permit.deployment)
            with permit.open() as domain:domain.check()
            return {'admitted':True,'reentry':True,'domain_id':c['domain_id'],'revision':0,'business_effects':0}
        if tree.path('creation-intent.json').exists():raise Rejected('Creation outcome unresolved; preserve partial state, no automatic retry/reset')
        if os.path.lexists(c['root']):raise Rejected('Existing state cannot enter fresh admission')
        tree.write('creation-intent.json',encode(intent));checkpoint('intent')
        with permit.open(create=True) as domain:
            checkpoint('complete');domain.check()
        return {'admitted':True,'reentry':False,'domain_id':c['domain_id'],'revision':0,'business_effects':0}


def bind_review(path,reference,*,reader=None,layout=None):
    """Consume actual exact reviewer evidence before a single config.review update."""
    from .scope import task_context
    from .admission import Admission,configured_reader
    tree=OwnedTree(Path(path).parent);c=strict_json(tree.read(Path(path).name));dep=Deployment.from_config(c)
    if reader is None and task_context():raise Rejected('Genuine coordinator only; retain task context')
    if not is_initial(c):raise Rejected('Use evolution review binding for successors')
    if c['review'] not in (None,reference):raise Rejected('Existing independent review is immutable')
    changed=copy.deepcopy(c);changed['review']=reference
    reader=reader or configured_reader(changed,deployment=dep)
    if not reader.production and (layout is None or not layout.test):raise Rejected('Synthetic review cannot bind native configuration')
    Admission(changed,reader,layout=layout,deployment=dep)
    with tree.lock('review.lock'):
        if strict_json(tree.read(Path(path).name))!=c:raise Rejected('Proposal changed before review binding')
        if c!=changed:tree.write(Path(path).name,encode(changed),replace=True)
    return {'config_sha256':digest(changed),'review':reference,'activation':False}
