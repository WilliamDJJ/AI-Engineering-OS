"""Bounded coordinator operations over the single admitted domain/store."""
from pathlib import Path
import os
from .domain import OwnedTree,identity,GateClosed
from .local import fields,strict_json,canonical_uuid,Rejected
from .admission import load_admission
from .lifecycle import open_runtime
from .workflow import bind_execution_authority,ExecutionRelease,UnknownOutcome
from .initializer import Initializer,PromotionRegistration,validate_promotion
from .protocol.rendering import canonical_json_bytes,content_sha256

OPERATIONS={'relay-pairing-dispatch':{'parent_operation_id'},'relay-pairing-observe':{'parent_operation_id','wrapper','observation_ref'},
 'relay-pairing-receive':{'parent_operation_id','wrapper','observation_ref'},'relay-admit':{'plan'},'relay-pairing':{'action','input'},
 'credential-action':{'plan','helper'},'credential-scope':{'input','helper'},'init':set(),'inspect':set(),'register':{'project_key'},
 'publish':{'project_key','request_id','decision'},'bind-execution':{'request_id','decision'},
 'execute':{'request_id','approval_sha256'},'capture':{'request_id'},'promote':{'project_key','decision'},'register-project':{'registration','decision'},'chat-control':{'action','expected_control_seq','decision'}}


def validate_operation(operation):
    verb=operation.get('operation');version=operation.get('schema_version')
    if verb not in OPERATIONS or type(version)is not int or version not in (1,2) or (verb=='chat-control' and version!=2):raise Rejected('Unsupported native operation/schema')
    fields(operation,{'schema_version','operation_id','operation'}|OPERATIONS[verb]|({'chat_binding'} if version==2 else set()))
    if version==2 and verb not in ('register-project','publish','bind-execution','execute','capture','chat-control'):raise Rejected('Unsupported chat operation')
    canonical_uuid(operation['operation_id'])


def check_operation_identity(domain,operation):
    """Read-only compatibility check, before any command/binding/control write.

    CHAT_OPERATION_INPUT also covers interrupted schema-2 binding before the
    command commit. The exclusive domain writer serializes reservation and use.
    """
    from .conversation import rows
    key=canonical_uuid(operation['operation_id'])
    value={'input_sha256':content_sha256(canonical_json_bytes(operation)),
           'operation':operation['operation']}
    for kind in ('NATIVE_COMMAND','CHAT_OPERATION_INPUT'):
        old=rows(domain,kind,key)
        if old and old!=[value]:raise Rejected('Operation ID reused with different input')
    return value


def execution_observation(workflow, operation):
    store = workflow.domain.store
    rid=canonical_uuid(operation['request_id']);approval=strict_json(store.read_blob(operation['approval_sha256']))
    if workflow.domain.read_only:
        effect = store.effect(rid + ':execute')
        if not effect or effect['disposition'] != 'COMMITTED':
            raise Rejected('Live readback requires a committed execution')
    try:ExecutionRelease(workflow).release(rid,approval)
    except (UnknownOutcome, TimeoutError):
        if workflow.domain.read_only:
            raise
    effect=store.effect(rid+':execute')
    if not effect:raise Rejected('Execution has no admitted intent')
    response=effect['response'] or {};confirmed=effect['disposition']=='COMMITTED'
    evidence=store.db.execute("SELECT data FROM events WHERE kind='COMMITTED' AND key=? ORDER BY seq DESC LIMIT 1",(rid+':execute',)).fetchone()
    detail=strict_json(evidence['data'].encode()) if evidence else {}
    result={'request_id':rid,'issue_id':store.request(rid)['issue_id'],
            'status_acknowledged':response.get('id')==store.request(rid)['issue_id'] and response.get('status')=='todo',
            'execution_confirmed':confirmed,'disposition':effect['disposition'],
            'confirmed_run_ids':detail.get('run_ids',[]) if confirmed else []}
    return result


def validate_project_scope(domain, operation, expected_project_root):
    verb = operation['operation']
    permit, store = domain.admission, domain.store
    if expected_project_root is not None:
        from .domain import checked_path
        selected=str(checked_path(Path(expected_project_root),exists=verb!='register-project' or operation['registration']['mode']!='new_idea'))
        if verb=='chat-control':
            from .desktop_decisions import operation_tree
            itree,ibase=operation_tree(domain)
            envelope=strict_json(itree.read(ibase+'chat/'+canonical_uuid(operation['chat_binding']['submission_id'])+'/source.json'))['envelope'];target=envelope['target']['root']
        elif verb=='register-project': target=operation['registration']['root']
        elif verb in ('publish','register','promote'):
            row=store.project(operation['project_key'],required=False)
            target=row['data']['root'] if row else permit.lane(operation['project_key'])['root']
        elif verb in ('bind-execution','execute','capture'):
            request=store.request(operation['request_id']);target=store.project(request['data']['project_key'])['data']['root']
        else: raise Rejected('Project-scoped GUI cannot submit domain-wide operations')
        if selected!=target:raise Rejected('Operation belongs to a different selected project')


def execute_operation(domain,workflow,operation,*,expected_project_root=None,private_input=None,publication_step=False):
    """Shared checked entry: tests substitute dependencies, not caller wiring."""
    if not domain.admission or not domain.admission.native:raise GateClosed('Native v2 admission required')
    domain.require_writer();permit=domain.admission;store=domain.store
    from .maintenance_recovery import reject_ordinary
    reject_ordinary(domain.tree,domain=domain)
    verb=operation.get('operation')
    validate_operation(operation)
    if private_input is not None and verb!='credential-action':
        raise Rejected('Private ingress requires the matching credential action')
    if publication_step and (verb!='publish' or operation['schema_version']!=2):
        raise Rejected('Bounded publication requires an exact chat operation')
    check_operation_identity(domain,operation)
    chat_result=None
    if operation['schema_version']==1 and operation.get('request_id'):
        from .conversation import effect_link
        if effect_link(domain,operation['request_id']+':create'):raise Rejected('Chat-linked request requires its exact source-bound operation')
    validate_project_scope(domain, operation, expected_project_root)
    if operation['schema_version']==2:
        from .conversation import bind_operation
        chat_result=bind_operation(domain,operation)
    key=canonical_uuid(operation['operation_id']);raw=canonical_json_bytes(operation);digest=content_sha256(raw)
    prior=store.db.execute("SELECT data FROM events WHERE kind='NATIVE_COMMAND' AND key=?",(key,)).fetchone()
    if prior and strict_json(prior['data'].encode())!={'input_sha256':digest,'operation':verb}:
        raise Rejected('Operation ID reused with different input')
    if not prior:
        store.blob(raw)
        with store.db:store.event('NATIVE_COMMAND',key,{'input_sha256':digest,'operation':verb})
    if verb in ('relay-admit','relay-pairing','relay-pairing-observe','relay-pairing-receive','relay-pairing-dispatch','credential-action','credential-scope'):
        from .relay_commands import execute
        result=execute(domain,operation,private_input=private_input)
    elif verb=='chat-control':result=chat_result
    elif verb=='register-project':
        from .operations import register_project
        result=register_project(domain,workflow,operation)
    elif verb in ('init','inspect'):
        result={'domain':domain.envelope,'root':str(domain.tree.root),'root_identity':domain.deployment.identity(domain.tree.root),
                'requests':store.db.execute('SELECT count(*) FROM requests').fetchone()[0],
                'effects':store.db.execute('SELECT count(*) FROM effects').fetchone()[0]}
    elif verb=='register':
        lane=permit.lane(operation['project_key'])
        if lane['kind']!='M2':raise Rejected('M3 must use the owned promotion consumer')
        old=store.project(lane['key'],required=False)
        if not old:permit.reserve(domain,lane['key'],create=True)
        result=PromotionRegistration(domain,workflow.provider).register(lane['key'])
    elif verb=='publish':
        rid=canonical_uuid(operation['request_id']);p=workflow.provider.project(operation['project_key'])
        preview=strict_json(OwnedTree(Path(p['data']['root'])).read('.ai/drafts/'+rid+'/planning-preview.json'))
        if preview['packet']['request_id']!=rid:raise Rejected('Frontend request identity differs')
        binding={'envelope':domain.envelope,'request_id':rid,'project_key':p['key'],
                 'project_id':p['project_id'],'resource_id':p['resource_id'],
                 'packet_sha256':preview['packet_sha256'],'spec_sha256':preview['spec_sha256']}
        approval=permit.authorize('publish',binding,operation['decision'])
        workflow.admit(p['key'],preview,domain.envelope,approval);result=workflow.publish(rid,yield_after_effect=True) if publication_step else workflow.publish(rid)
        if publication_step and result is None:
            return {'continuation':'PENDING','operation_id':key,'operation':verb,'phase':store.request(rid)['phase']}
    elif verb=='bind-execution':
        rid=canonical_uuid(operation['request_id']);approval=bind_execution_authority(workflow,rid,operation['decision'])
        result={'approval_sha256':store.blob(canonical_json_bytes(approval)),'binding':approval['binding']}
    elif verb=='execute':
        result = execution_observation(workflow, operation)
    elif verb=='capture':
        rid=canonical_uuid(operation['request_id']);value=workflow.capture_handoff(rid)
        row=store.request(rid);p=workflow.provider.project(row['data']['project_key'])
        result={'request_id':rid,'captured':bool(value),'handoff':value}
        if value:result.update(root=p['data']['root'],body_relative='.ai/bridge/outbox/handoffs/'+value['sha256']+'.md',
                              pointer_relative='.ai/bridge/outbox/handoffs/'+row['issue_id']+'-latest.json')
    else:
        lane=permit.lane(operation['project_key'])
        if lane['kind']!='M3':raise Rejected('Only the exact M3 idea can promote')
        tree=OwnedTree(Path(lane['idea_root']));packet=strict_json(tree.read('.bridge/inbox/'+lane['key']+'.request.json'))
        validate_promotion(packet)
        if packet['request_id']!=lane['key']:raise Rejected('Idea request is outside reservation')
        materials={k:tree.read(v) for k,v in packet['bundle'].items()}
        binding={'envelope':domain.envelope,'request_id':lane['key'],'project_key':lane['key'],
                 'packet_sha256':content_sha256(canonical_json_bytes(packet)),
                 'origin_sha256':content_sha256(materials['origin_handoff_relative_path']),
                 'spec_sha256':content_sha256(materials['initial_spec_relative_path']),
                 'idea_root':lane['idea_root'],'idea_identity':domain.deployment.identity(tree.root),'destination':lane['root']}
        existing=store.project(lane['key'],required=False)
        if existing:
            old=existing['data']['promotion']['idea_identity']
            if not domain.matches(tree.root,old):raise Rejected('Idea object changed')
            binding['idea_identity']=old
        authority=permit.ancestor(existing['data']['admission_sha256'],'projects',lane['key'],existing['data']) if permit.evolved and existing else permit
        approval=authority.authorize('promote',binding,operation['decision'])
        result=Initializer(domain).initialize(packet,idea_root=tree.root,desktop=permit.layout.desktop,envelope=domain.envelope,approval=approval)
        result.update(PromotionRegistration(domain,workflow.provider).register(lane['key']))
        result['remote_project']='REGISTERED'
    result={'operation_id':key,'operation':verb,'mode':domain.mode,**permit.applicability,**result}
    result_ref={'sha256':store.blob(canonical_json_bytes(result))}
    previous=store.db.execute("SELECT data FROM events WHERE kind='NATIVE_RESULT' AND key=? ORDER BY seq DESC LIMIT 1",(key,)).fetchone()
    if previous is None or strict_json(previous['data'].encode())!=result_ref:
        with store.db:store.event('NATIVE_RESULT',key,result_ref)
    return result


def run_command(config_path,operation,input_relative,*,reader=None,layout=None,transport_factory=None,submit_mode=False,fault_after=None,boundary=None,deployment=None,expected_input_sha256=None,expected_config_sha256=None,expected_project_root=None):
    from .deployment import Deployment
    from .evolution import read
    config=read(config_path)
    if expected_config_sha256 is not None and content_sha256(OwnedTree(Path(config_path).parent).read(Path(config_path).name)) != expected_config_sha256:
        raise Rejected("Reviewed configuration changed")
    deployment=Deployment.from_config(config,deployment or (layout.deployment if layout else getattr(reader,"deployment",None)))
    # Only isolated tests inject layout/reader/transport; the actual CLI exposes none.
    system=layout.system if layout is not None and layout.test else deployment.path('system')
    from .evolution import read,configuration_path
    config=read(Path(config_path));evolved=config.get('schema_version')in (3,4)
    expected=configuration_path(config,system,deployment=deployment) if evolved else system/deployment.value['legacy_native_relative']
    if Path(config_path)!=expected:raise Rejected('Exact native configuration path required')
    prefix='' if config.get('fresh_setup') else deployment.value['operations_relative']+'/'
    input_tree=OwnedTree(deployment.path('operation_root') if config.get('fresh_setup') else system)
    if not isinstance(input_relative,str) or not input_relative.startswith(prefix) or '/' in input_relative[len(prefix):] or not input_relative.endswith('.json'):
        raise Rejected('Exact operation-input directory required')
    operation_raw=input_tree.read(input_relative)
    if expected_input_sha256 is not None and content_sha256(operation_raw)!=expected_input_sha256:
        raise Rejected("Reviewed operation input changed")
    value=strict_json(operation_raw)
    if value.get('operation')!=operation or input_relative!=prefix+canonical_uuid(value.get('operation_id'))+'.json':
        raise Rejected('Operation file identity mismatch')
    validate_operation(value)
    if submit_mode or evolved:
        from .lifecycle import submit
        return submit(config_path,value,fault_after=fault_after,reader=reader,layout=layout,deployment=deployment,transport_factory=transport_factory,boundary=boundary,expected_project_root=expected_project_root)
    # open_runtime verifies admission/auth context and shares the actual store.
    domain,runner=open_runtime(config_path,create=operation=='init',reader=reader,layout=layout,deployment=deployment,transport_factory=transport_factory)
    try:return execute_operation(domain,runner.workflow,value,expected_project_root=expected_project_root)
    finally:domain.close()
