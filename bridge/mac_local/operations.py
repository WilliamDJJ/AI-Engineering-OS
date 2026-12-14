"""Reviewed ordinary registration, immutable onboarding and bounded M4 producers."""
from pathlib import Path
import copy
from .domain import OwnedTree,checked_path,identity,path_key,GateClosed
from .local import Rejected,fields,canonical_uuid,strict_json,now
from .admission import document_marker,digest
from .fs_identity import matches
from .protocol.rendering import canonical_json_bytes,content_sha256


def admission_record(permit,key):
    rows=permit.store.db.execute("SELECT data FROM events WHERE kind='PROJECT_ADMISSION' AND key=?",(key,)).fetchall()
    if len(rows)!=1:raise Rejected('One explicit ordinary project admission required')
    record=strict_json(rows[0]['data'].encode());raw=permit.store.read_blob(record['input_sha256']);value=strict_json(raw)
    content=permit._comment(value['decision'],permit.deployment.binding('human'),'member')
    if document_marker(content,'AIEB-PROJECT-APPROVAL-V1')!={'action':'promote' if value['registration']['mode']=='new_idea' else 'register','binding':value['registration']}:raise Rejected('Ordinary project decision changed')
    return value

def dynamic_lane(permit,key):
    value=admission_record(permit,key);r=value['registration']
    if r['project_key']!=key or r['domain']!={'domain_id':permit.config['domain_id'],'generation':permit.config['generation']} or r['revision']>permit.config.get('revision',0):raise Rejected('Foreign dynamic admission')
    return {'key':key,'kind':'ORDINARY','root':r['root'],'idea_root':r['idea_root'],'project_id':r['project_id'],'resource_id':r['resource_id']}

def promotion_approval(permit,binding,decision):
    value=admission_record(permit,binding['project_key']);r=value['registration']
    if r['mode']!='new_idea' or decision!=value['decision']:raise Rejected('Promotion requires its actual member decision')
    expected={'envelope':r['domain'],'request_id':r['project_key'],'project_key':r['project_key'],'packet_sha256':digest(r['packet']),
      'origin_sha256':r['materials']['origin_handoff_relative_path'],'spec_sha256':r['materials']['initial_spec_relative_path'],
      'idea_root':r['idea_root'],'idea_identity':r['idea_identity'],'destination':r['root']}
    if binding!=expected:raise Rejected('Promotion material/binding differs from approved input')
    record=strict_json(permit.store.db.execute("SELECT data FROM events WHERE kind='PROJECT_ADMISSION' AND key=?",(binding['project_key'],)).fetchone()['data'].encode())
    sha=record['admission_sha256']
    if sha!=permit.sha:permit.ancestor(sha,'projects',binding['project_key'],permit.store.project(binding['project_key'])['data'])
    return {'mode':'SOURCE_AUTHORITY','action':'promote','binding':binding,'decision':decision,'admission_sha256':sha}

def register_project(domain,workflow,value):
    from .initializer import Initializer,PromotionRegistration,validate_promotion
    permit=domain.admission
    if not permit.evolved:raise Rejected('Ordinary registration needs reviewed revision policy')
    from .native import validate_operation
    validate_operation(value)
    if value['schema_version']==2:
        from .conversation import bind_operation
        bind_operation(domain,value)
    r=value['registration'];fields(r,{'project_key','domain','revision','mode','root','idea_root','project_id','resource_id','root_identity','idea_identity','packet','materials','daemon_id','execution_mode'})
    key=canonical_uuid(r['project_key'])
    if r['domain']!=domain.envelope or r['mode'] not in ('new_idea','existing_project') or (r['daemon_id'],r['execution_mode'])!=(domain.deployment.binding('daemon'),'in_place'):raise Rejected('Unapproved ordinary binding')
    prior_row=domain.store.db.execute("SELECT data FROM events WHERE kind='PROJECT_ADMISSION' AND key=?",(key,)).fetchone()
    prior_record=strict_json(prior_row['data'].encode()) if prior_row else None
    if prior_record:
        if admission_record(permit,key)!=value:raise Rejected('Original registration input changed')
        if prior_record['admission_sha256']!=permit.sha:
            original=domain.store.project(key);permit.ancestor(prior_record['admission_sha256'],'projects',key,original['data'])
    elif r['revision']!=permit.config['revision']:raise Rejected('New registration requires current revision')
    if key in [x['key'] for x in permit.config['lanes']]:raise Rejected('Fixture lane cannot be re-admitted')
    root=checked_path(Path(r['root']),exists=False)
    if root.parent!=permit.layout.desktop or root in (permit.layout.system,permit.layout.incubator):raise Rejected('Independent exact Desktop root required')
    content=permit._comment(value['decision'],domain.deployment.binding('human'),'member')
    expected={'action':'promote' if r['mode']=='new_idea' else 'register','binding':r}
    if document_marker(content,'AIEB-PROJECT-APPROVAL-V1')!=expected:raise Rejected('Actual human registration/promotion decision required')
    for row in domain.store.db.execute('SELECT key,data,project_id,resource_id FROM projects'):
        if row['key']!=key and (path_key(strict_json(row['data'].encode())['root'])==path_key(root) or (r['project_id'] and r['project_id']==row['project_id']) or (r['resource_id'] and r['resource_id']==row['resource_id'])):raise Rejected('Ordinary registration collision')
    existing=domain.store.project(key,required=False)
    if r['mode']=='new_idea':
        if r['project_id'] is not None or r['resource_id'] is not None or r['root_identity'] is not None:raise Rejected('New idea cannot import remote/local identities')
        idea=checked_path(Path(r['idea_root']))
        if idea.parent!=permit.layout.incubator or not domain.matches(idea,r['idea_identity']):raise Rejected('Exact owned idea required')
        validate_promotion(r['packet'])
        if r['packet']['request_id']!=key or r['packet']['formal_project']['folder_name']!=root.name:raise Rejected('Ordinary packet identity mismatch')
        fields(r['materials'],set(r['packet']['bundle']))
        for k,rel in r['packet']['bundle'].items():
            if content_sha256(OwnedTree(idea).read(rel))!=r['materials'][k]:raise Rejected('Approved idea material changed')
        if root.exists() and not existing:raise Rejected('Unknown destination cannot be adopted')
    else:
        from .domain import remote_id
        remote_id(r['project_id'], deployment=domain.deployment);remote_id(r['resource_id'], deployment=domain.deployment)
        if not root.exists() or not domain.matches(root,r['root_identity']) or any(r[k] is not None for k in ('idea_root','idea_identity','packet','materials')):raise Rejected('Existing-project exact identity required')
        if not existing and any(OwnedTree(root).path(n).exists() for n in ('.ai/promotion-owner.json','.ai/new-domain-owner.json','.ai/bridge/state.sqlite3')):raise Rejected('Unknown operational ownership cannot be imported')
    prior=domain.store.db.execute("SELECT data FROM events WHERE kind='PROJECT_ADMISSION' AND key=?",(key,)).fetchone()
    h=domain.store.blob(canonical_json_bytes(value));record=prior_record or {'input_sha256':h,'admission_sha256':permit.sha,'revision':r['revision']}
    if prior and strict_json(prior['data'].encode())!=record:raise Rejected('Project admission changed')
    if not prior:
        with domain.store.db:domain.store.event('PROJECT_ADMISSION',key,record)
    if r['mode']=='new_idea':
        b={'envelope':domain.envelope,'request_id':key,'project_key':key,'packet_sha256':digest(r['packet']),'origin_sha256':r['materials']['origin_handoff_relative_path'],'spec_sha256':r['materials']['initial_spec_relative_path'],'idea_root':r['idea_root'],'idea_identity':r['idea_identity'],'destination':r['root']}
        Initializer(domain).initialize(r['packet'],idea_root=Path(r['idea_root']),desktop=permit.layout.desktop,envelope=domain.envelope,approval=promotion_approval(permit,b,value['decision']))
        return PromotionRegistration(domain,workflow.provider).register(key)
    permit.reserve(domain,key);workflow.provider.get_reserved_project(key);workflow.provider.check_routing(key)
    row=domain.store.project(key)
    return {'project_id':row['project_id'],'resource_id':row['resource_id'],'root':r['root']}

def verify_onboarding(domain,key,tree,manifest):
    from .evolution import MUTABLE
    row=domain.store.db.execute("SELECT data FROM events WHERE kind='ONBOARDING_ORIGIN_BOUND' AND key=? ORDER BY seq LIMIT 1",(key,)).fetchone()
    if row:
        evidence=strict_json(row['data'].encode())
        if evidence['root']!=str(tree.root) or evidence['files']!=manifest['files']:raise Rejected('Onboarding origin evidence changed')
        for rel,h in manifest['files'].items():
            raw=tree.read(rel)
            if rel in MUTABLE:
                if not raw.strip() or content_sha256(domain.store.read_blob(h))!=h:raise Rejected('Missing original/current memory')
            elif content_sha256(raw)!=h:raise Rejected('Immutable onboarding bytes changed')
        return
    for rel,h in manifest['files'].items():
        raw=tree.read(rel)
        if content_sha256(raw)!=h:raise Rejected('Cannot freeze changed onboarding originals')
        domain.store.blob(raw)
    with domain.store.db:domain.store.event('ONBOARDING_ORIGIN_BOUND',key,{'root':str(tree.root),'files':manifest['files']})

class CanaryFault(Rejected):pass

def arm_fault(domain,workflow,operation,point):
    rid=operation.get('request_id');permit=domain.admission
    if not permit.evolved or operation.get('operation')!='publish' or not permit.is_canary(rid):raise Rejected('Fault injection is only admitted M4 canary publication')
    reservation=next(x for x in permit.config['canary_requests'] if x['request_id']==rid)
    index=permit.config['canary_requests'].index(reservation);expected=('create:effect','assign:effect')[index]
    if point!=expected or operation['project_key']!=reservation['project_key']:raise Rejected('Wrong canary fault boundary')
    if workflow.provider.authenticated_actor()!={'id':domain.deployment.binding('human'),'type':'member'}:raise Rejected('Canary fault needs genuine member context')
    permit.verify_milestones(domain.store,operation['decision']['milestones'])
    tree=domain.tree;rel='faults/'+rid+'.json';expected_arm={'operation_sha256':digest(operation),'point':point,'request_id':rid,'state':'ARMED'}
    if tree.path(rel).exists():
        arm=strict_json(tree.read(rel))
        if arm.get('operation_sha256')!=digest(operation) or arm.get('point')!=point:raise Rejected('Conflicting canary arm')
        # Once fired/uncertain, reentry is reconciliation only and never rearms.
        return
    effect=domain.store.effect(rid+':'+point.split(':')[0])
    if effect is not None:raise Rejected('Cannot arm after an effect intent exists')
    tree.write(rel,canonical_json_bytes(expected_arm))
    def checkpoint(at):
        if at==point:
            tree.write(rel,canonical_json_bytes({**expected_arm,'state':'FIRED','at':now()}),replace=True)
            raise CanaryFault('Controlled canary response loss; reconcile identical operation')
    workflow.checkpoint=checkpoint

def canary_draft(permit,request_id,input_relative,*,checkpoint=lambda _:None):
    from .evolution import chain,db_read
    from .local import draft_values
    import datetime as dt
    if not permit.evolved or not permit.is_canary(request_id):raise Rejected('Only exact reserved canary IDs')
    chain(permit.config['root'],permit.config)
    item=next(x for x in permit.config['canary_requests'] if x['request_id']==request_id);lane=permit.lane(item['project_key'])
    index=permit.config['canary_requests'].index(item);expected='.ai/frontend/m4-canary-'+('create','assign')[index]+'-discussion.json'
    if input_relative!=expected:raise Rejected('Exact genuine canary input required')
    tree=OwnedTree(Path(lane['root']));raw=tree.read(input_relative);discussion=strict_json(raw)
    if not permit.test:
        pass
        actual=strict_json(OwnedTree(permit.deployment.path('native_evidence_root')).read('frontend/m4-canary-inputs.json'))['canaries'][index]
        if actual['request_id']!=request_id or actual['root']!=str(tree.root) or content_sha256(raw)!=actual['sha256']:raise Rejected('Genuine canary discussion changed')
    db=db_read(permit.config['root'])
    try:
        row=db.execute('SELECT data FROM projects WHERE key=?',(lane['key'],)).fetchone()
        if row is None or not matches(tree.root,strict_json(row['data'].encode())['root_identity'],permit.config.get('identity_contract')):raise Rejected('Canary project identity changed')
    finally:db.close()
    rel='.ai/drafts/'+request_id;intent=rel+'/producer-intent.json'
    with tree.lock('.ai/drafts/.draft.lock'):
        if tree.path(intent).exists():
            saved=strict_json(tree.read(intent));created=saved['created_at']
            if saved['discussion_sha256']!=content_sha256(canonical_json_bytes(discussion)):raise Rejected('Same-ID draft input changed')
        else:
            if tree.path(rel).exists():raise Rejected('Unknown partial canary draft')
            created=now();saved={'created_at':created,'discussion_sha256':content_sha256(canonical_json_bytes(discussion))}
            tree.write(intent,canonical_json_bytes(saved))
        genesis=strict_json(OwnedTree(Path(permit.config['root'])).read('domain.json'))
        if dt.datetime.fromisoformat(created.replace('Z','+00:00'))<dt.datetime.fromisoformat(genesis['created_at'].replace('Z','+00:00')):raise Rejected('Pre-domain canary draft')
        data,spec,receipt=draft_values(discussion,request_id,created)
        checkpoint('intent');tree.write(rel+'/discussion.json',data);checkpoint('discussion')
        tree.write(rel+'/spec.md',spec);checkpoint('spec');tree.write(rel+'/draft.json',canonical_json_bytes(receipt))
        return receipt
