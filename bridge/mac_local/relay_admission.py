"""Phased relay eligibility in the existing admitted domain and event journal.

Configuration expresses intent. Admission reconsumes attributed member/reviewer
evidence; protected native authority and business approval remain separate.
The parent P1 transport descriptor is deliberately not inferred from JSON files.
"""
import copy
import os
from pathlib import Path
import uuid
from . import relay as R, relay_pairing as P
from .admission import digest, document_marker
from .local import Rejected
from .relay_provisioning import Binding

POLICY={'helper','helper_sha256','source_sha256','owner_ref','setup_ref','scope_id'}
SCOPE={'schema','scope_id','job','key_operation_id','gate_operation_id','expires_at','lease_ms','return_until','decision'}


def reject(code):raise Rejected(code)
def rows(d,kind,key):
    from .conversation import rows as read
    return read(d,kind,key)
def append(d,kind,key,value):
    d.require_writer()
    old=rows(d,kind,key)
    if old and old!=[value]:reject('RELAY_OPERATION_CONFLICT')
    if not old:
        with d.store.db:d.store.event(kind,key,value)
    return value


def policy(value):
    P.shape(value,POLICY)
    from .conversation import hash_value
    for key in ('helper_sha256','source_sha256'):hash_value(value[key])
    if type(value['helper'])is not str or not Path(value['helper']).is_absolute():reject('RELAY_HELPER_REQUIRED')
    P.uuid4(value['scope_id'])
    for key in ('owner_ref','setup_ref'):
        P.shape(value[key],{'issue_id','comment_id','sha256'})
        P.scalar(value[key]['issue_id']);P.scalar(value[key]['comment_id']);hash_value(value[key]['sha256'])
    return value


def binding(permit):
    c=R.validate_config(permit.config.get('relay'))
    if c is None or c['schema']!=2:reject('RELAY_SETUP_ADMISSION_REQUIRED')
    p=policy(c['admission'])
    b=Binding(os.getuid(),c['relay_id'],c['site_origin'],c['owner_id'],c['device_id']);b.check()
    return {'schema':1,'domain_id':permit.config['domain_id'],'root':permit.config['root'],
            'binding':b.identity(),'helper':p['helper'],'helper_sha256':p['helper_sha256'],
            'source_sha256':p['source_sha256'],'candidate_source_sha256':permit.config['candidate_source_sha256'],
            'installation_sha256':digest(permit.config.get('installation')),
            'targets_sha256':digest(c['targets']),'contract_sha256':c['contract_sha256']}


def validate_setup(permit,action_binding=None,*,refresh=True):
    if permit is None:reject('RELAY_SETUP_ADMISSION_REQUIRED')
    if not permit.test:
        from .scope import task_context
        if task_context():reject('Task context cannot operate relay')
    if refresh:permit.recheck()  # Existing independent completed review/source closure.
    b=binding(permit);p=permit.config['relay']['admission']
    from .native_runtime import source_sha
    if b['source_sha256']!=source_sha():reject('RELAY_HELPER_SOURCE_CHANGED')
    owner=document_marker(permit._comment(p['owner_ref'],permit.deployment.binding('human'),'member'),'AIEB-RELAY-OWNER-V1')
    expected={'site_id':b['binding']['site_id'],'site_origin':b['binding']['site_origin'],
              'owner_id':b['binding']['owner_id'],'provenance':'PARENT_VERIFIED_SITE_SCOPED_OWNER'}
    if owner!=expected:reject('RELAY_OWNER_PROVENANCE_MISMATCH')
    decision=document_marker(permit._comment(p['setup_ref'],permit.deployment.binding('human'),'member'),'AIEB-RELAY-SETUP-V1')
    if decision!={'action':'SETUP','binding':b}:reject('RELAY_SETUP_DECISION_MISMATCH')
    if action_binding is not None:
        if action_binding.get('binding')!=b['binding'] or action_binding.get('helper_sha256')!=b['helper_sha256'] or action_binding.get('source_sha256')!=b['source_sha256']:
            reject('RELAY_ACTION_BINDING_MISMATCH')
    return b


def issue_setup(d,operation_id):
    P.uuid4(operation_id);b=validate_setup(d.admission)
    value={'stage':'SETUP_ADMITTED','binding':b,'admission_sha256':d.admission.sha,'envelope':d.envelope,'execution_authority':False}
    append(d,'RELAY_SETUP',operation_id,value)
    return value


def require_setup(d,*,refresh=False):
    d.check()
    return _setup_records(d,refresh=refresh)


def _setup_records(d,*,refresh=False):
    b=validate_setup(d.admission,refresh=refresh)
    found=[R.parse(r['data'].encode()) for r in d.store.db.execute("SELECT data FROM events WHERE kind='RELAY_SETUP'")]
    if not any(v['binding']==b and v['envelope']==d.envelope and v['admission_sha256']==d.admission.sha for v in found):reject('RELAY_SETUP_NOT_COMMITTED')
    return b


def validate_scope(d,value,*,current=True,return_only=False):
    P.shape(value,SCOPE);P.uuid4(value['scope_id'])
    if type(value['schema'])is not int or value['schema']!=1:reject('RELAY_SCOPE_INVALID')
    from .relay_site import snapshot
    job=snapshot(copy.deepcopy(value['job']));c=d.admission.config['relay']
    if value['scope_id']!=c['admission']['scope_id'] or job['approval']['owner_binding']!=c['owner_id']:reject('RELAY_SCOPE_BINDING_MISMATCH')
    target=c['targets'].get(job['project_ref'])
    if target is None:reject('RELAY_SCOPE_TARGET_MISMATCH')
    from .fs_identity import persistent
    if persistent(Path(target['root']))!=target['identity']:reject('RELAY_SCOPE_TARGET_CHANGED')
    for key in ('key_operation_id','gate_operation_id'):P.uuid4(value[key])
    for key in ('expires_at','lease_ms','return_until'):P.integer(value[key])
    # Return-only transport stays within the original explicitly bound expiry.
    # After expiry, retain pending evidence without extending access.
    if not 0<value['lease_ms']<=900000 or value['return_until']!=value['expires_at']:reject('RELAY_SCOPE_INVALID')
    payload={k:v for k,v in value.items() if k!='decision'}
    actual=document_marker(d.admission._comment(value['decision'],d.deployment.binding('human'),'member'),'AIEB-RELAY-SCOPE-V1')
    if actual!={'action':'APPROVE_EXACT_SCOPE_AND_RENEWAL','scope':payload,'setup_binding':binding(d.admission)}:reject('RELAY_SCOPE_DECISION_MISMATCH')
    if current:
        if P.now_ms()>=value['expires_at']:reject('RELAY_SCOPE_EXPIRED')
        if rows(d,'RELAY_WITHDRAW',value['scope_id']):reject('RELAY_SCOPE_WITHDRAWN')
        # Any local imported plan edit/cancel is authoritative over continuation.
        for row in d.store.db.execute("SELECT key,data FROM events WHERE kind='RELAY_SITE_IMPORT'"):
            observed=R.parse(row['data'].encode(),limit=1048576)
            imported=R.parse(d.store.read_blob(observed['local_blob_sha256']),limit=1048576)
            if imported['job']['job_id']!=job['job_id']:continue
            if imported['job']!=job:reject('RELAY_SCOPE_CHANGED')
            projected=rows(d,'RELAY_ENVELOPE',row['key'])
            if projected:
                from .conversation import Conversation
                conversation=Conversation(projected[0]['root']);envelope=conversation.envelope(row['key'])
                if digest(envelope)!=projected[0]['sha256']:reject('RELAY_SCOPE_CHANGED')
                if conversation.documents(envelope['plan']['plan_id'])!=envelope['plan']:reject('RELAY_SCOPE_CHANGED')
                if rows(d,'CHAT_CANCEL_REQUESTED',row['key']) or rows(d,'RELAY_CANCELLED',row['key']):reject('RELAY_SCOPE_WITHDRAWN')
                # requests.COMPLETED is the historical publication checkpoint,
                # before the separate execution decision. It is not completion
                # of the approved engineering scope. Stop new business authority
                # immediately after an eligible terminal return is committed.
                for event in rows(d,'RELAY_OUTBOX',row['key']):
                    terminal=event['core_state']=='READY_FOR_HUMAN_REVIEW' or (event['core_state']=='PUBLISHED_BACKLOG' and 'execute' not in envelope['actions'])
                    if terminal and not return_only:reject('RELAY_SCOPE_TERMINAL')
    return value


def save_scope(d,value):
    require_setup(d,refresh=True);validate_scope(d,value)
    return append(d,'RELAY_SCOPE',value['scope_id'],value)


def get_scope(d,scope_id=None,*,return_only=False):
    c=d.admission.config['relay'];key=scope_id or c['admission']['scope_id'];P.uuid4(key)
    if key!=c['admission']['scope_id']:reject('RELAY_SCOPE_BINDING_MISMATCH')
    found=rows(d,'RELAY_SCOPE',key)
    if len(found)!=1:reject('RELAY_SCOPE_REQUIRED')
    return validate_scope(d,found[0],return_only=return_only)


def active_device(d,reference):
    P.reference(reference);found=[]
    latest={r['key']:R.parse(r['data'].encode(),limit=8192) for r in d.store.db.execute("SELECT key,data FROM events WHERE kind='P1_DEVICE' ORDER BY seq")}
    for v in latest.values():
        if v['reference']==reference:found.append(v['device'])
    if len(found)!=1 or not found[0]['active']:reject('RELAY_ACTIVE_ENROLLMENT_REQUIRED')
    for r in d.store.db.execute("SELECT key,data FROM events WHERE kind='P1_INTENT'"):
        v=R.parse(r['data'].encode(),limit=8192)
        if v['reference']==reference and (v['action']=='revoke' or rows(d,'P1_CANCEL',r['key'])):reject('RELAY_DEVICE_WITHDRAWN')
    if not rows(d,'P1_AUTHENTICATED_DEVICE',P.fingerprint(reference['public_key'])):reject('RELAY_AUTHENTICATED_ENROLLMENT_REQUIRED')
    return found[0]


def validate_worker(d,scope_id=None,*,refresh=False,require_commit=True,return_only=False):
    from .conversation import active_guard
    active_guard(d)
    return _worker_records(d,scope_id,refresh=refresh,require_commit=require_commit,return_only=return_only)


def _worker_records(d,scope_id=None,*,refresh=False,require_commit=True,return_only=False):
    # Caller has just checked the active exclusive owner. This helper performs
    # the same records validation without recursively re-hashing the whole
    # installed package. It caches no result and crosses no external boundary.
    _setup_records(d,refresh=refresh);scope=get_scope(d,scope_id,return_only=return_only)
    refs=rows(d,'CREDENTIAL_AUTHORITY',scope['scope_id'])
    if len(refs)!=1:reject('CREDENTIAL_AUTHORITY_REQUIRED')
    a=refs[0];ref=a['public_reference'];active_device(d,ref)
    if a['scope_sha256']!=digest(scope) or a['envelope']!=d.envelope or a['admission_sha256']!=d.admission.sha:reject('CREDENTIAL_AUTHORITY_CHANGED')
    for k in ('key_operation_id','gate_operation_id'):
        if a[k]!=scope[k] or not rows(d,'CREDENTIAL_RECEIPT',scope[k]):reject('CREDENTIAL_GENERATION_MISMATCH')
    if rows(d,'CREDENTIAL_WITHDRAW',scope['scope_id']):reject('CREDENTIAL_AUTHORITY_WITHDRAWN')
    for row in d.store.db.execute("SELECT key,data FROM events WHERE kind='CREDENTIAL_INTENT'"):
        v=R.parse(row['data'].encode())
        if v['binding']==Binding(**binding(d.admission)['binding']).metadata() and not rows(d,'CREDENTIAL_RECEIPT',row['key']):
            if v['action']!='renew-use':reject('ORIGINAL_OPERATION_REQUIRED')
            grants=[R.parse(r['data'].encode()) for r in d.store.db.execute("SELECT data FROM events WHERE kind='CREDENTIAL_USE_BINDING' ORDER BY seq")]
            grants=[r for r in grants if r.get('scope_id')==scope['scope_id']]
            if not grants:reject('ORIGINAL_OPERATION_REQUIRED')
            g=grants[-1]['grant'];renewals=rows(d,'CREDENTIAL_RENEWAL',g['operation_id'])
            if len(renewals)!=1 or renewals[0]['scope_id']!=scope['scope_id'] or row['key']!=renewals[0]['operation_id']:reject('ORIGINAL_OPERATION_REQUIRED')
    if require_commit:
        expected={'stage':'WORKER_ADMITTED','scope_sha256':digest(scope),'authority_sha256':digest(a),'admission_sha256':d.admission.sha,'execution_authority':False}
        if rows(d,'RELAY_WORKER',scope['scope_id'])!=[expected]:reject('RELAY_WORKER_NOT_COMMITTED')
    return scope,a


def validate_transport(d,scope_id=None,*,refresh=False):
    """The same still-valid scope may finish its narrowly bound return duties.

    Expiry, cancellation, revoked device and changed bindings never fall back.
    Only terminal business state selects evidence transport, with per-request
    content checks and no business dispatch through this authority.
    """
    try:return (*validate_worker(d,scope_id,refresh=refresh),False)
    except Rejected as error:
        if str(error)!='RELAY_SCOPE_TERMINAL':raise
    return (*validate_worker(d,scope_id,refresh=refresh,return_only=True),True)


def transport_request(d,path,body):
    scope,a,terminal=validate_transport(d)
    if not terminal:return
    value=R.parse(body,limit=16000);name=path.removeprefix('/api/agent/v1/')
    if name=='deliveries/claim' and value=={}:return
    if name in ('deliveries/report','deliveries/reconcile'):
        attempts=rows(d,'SITE_DELIVERY_ATTEMPT',value.get('attempt_id'))
        if len(attempts)!=1 or attempts[0]['delivery_id']!=value.get('delivery_id'):reject('RETURN_ATTEMPT_BINDING_REQUIRED')
        if name=='deliveries/report' and rows(d,'SITE_REPORT_INPUT',value['attempt_id'])!=[value]:reject('RETURN_REPORT_CHANGED')
        return
    if name in ('events','events/reconcile'):
        event_id=value.get('event_id');old=rows(d,'SITE_EVENT_INPUT',event_id)
        if len(old)!=1 or old[0]['job_id']!=scope['job']['job_id']:reject('RETURN_EVENT_BINDING_REQUIRED')
        if name=='events/reconcile':
            if value!={'job_id':old[0]['job_id'],'event_id':event_id}:reject('RETURN_EVENT_CHANGED')
        elif {k:x for k,x in value.items() if k not in ('lease_token','lease_generation','control_generation','evidence_only')}!=old[0]:reject('RETURN_EVENT_CHANGED')
        return
    reject('TERMINAL_SCOPE_RETURN_ONLY')


def admit_worker(d,scope_id):
    scope,a=validate_worker(d,scope_id,refresh=True,require_commit=False)
    return append(d,'RELAY_WORKER',scope_id,{'stage':'WORKER_ADMITTED','scope_sha256':digest(scope),'authority_sha256':digest(a),'admission_sha256':d.admission.sha,'execution_authority':False})


def withdraw_scope(d,scope_id,reason):
    P.uuid4(scope_id)
    if reason not in ('CANCELLED','COMPLETED','REMOTE_REVOKE','LOCAL_WITHDRAW','ENROLLMENT_CANCELLED'):reject('RELAY_WITHDRAW_REASON')
    if not rows(d,'RELAY_WITHDRAW',scope_id):append(d,'RELAY_WITHDRAW',scope_id,{'reason':reason,'new_use':False,'obligations':P.OBLIGATION})
    return rows(d,'RELAY_WITHDRAW',scope_id)[0]


def check_job(d,job):
    if d.admission.config.get('relay',{}).get('schema')!=2:return
    scope,_=validate_worker(d)
    if job!=scope['job']:reject('RELAY_JOB_OUTSIDE_APPROVED_SCOPE')


def cleanup_allowed(d):
    """Exact local removal cannot discard material needed for unknown work."""
    d.require_writer()
    if d.store.db.execute("SELECT 1 FROM effects WHERE disposition!='COMMITTED' LIMIT 1").fetchone():reject('LOCAL_CLEANUP_UNRESOLVED_EFFECT')
    # A released public handoff may have reached the parent before this process
    # could record an uncertain call. Missing UNKNOWN is not proof of no call.
    for row in d.store.db.execute("SELECT key FROM events WHERE kind='P1_HANDOFF'"):
        if not rows(d,'P1_OBSERVATION',row['key']):reject('LOCAL_CLEANUP_PARENT_OBSERVATION_REQUIRED')
    for kind,receipt in (('CREDENTIAL_INTENT','CREDENTIAL_RECEIPT'),('P1_UNKNOWN','P1_RECEIPT')):
        for r in d.store.db.execute('SELECT key FROM events WHERE kind=?',(kind,)):
            if not rows(d,receipt,r['key']):
                handoff=rows(d,'P1_HANDOFF',r['key']) if kind=='P1_UNKNOWN' else []
                observed=rows(d,'P1_OBSERVATION',r['key']) if handoff and handoff[0]['action'] in ('challenge','status') else []
                if not observed:reject('LOCAL_CLEANUP_ORIGINAL_OPERATION_REQUIRED')
    for r in d.store.db.execute("SELECT key FROM events WHERE kind='SITE_DELIVERY_ATTEMPT'"):
        if not rows(d,'SITE_REPORT_RECEIPT',r['key']):reject('LOCAL_CLEANUP_PENDING_DELIVERY_REPORT')
    for r in d.store.db.execute("SELECT data FROM events WHERE kind='RELAY_OUTBOX'"):
        v=R.parse(r['data'].encode())
        if not rows(d,'RELAY_EVENT_RECEIPT',v['event_id']):reject('LOCAL_CLEANUP_PENDING_RETURN')
        if v['core_state']=='READY_FOR_HUMAN_REVIEW':
            attempts=[R.parse(x['data'].encode()) for x in d.store.db.execute("SELECT data FROM events WHERE kind='SITE_DELIVERY_ATTEMPT'")]
            receipt=rows(d,'RELAY_EVENT_RECEIPT',v['event_id'])[0]['event_receipt_id']
            reports=[rows(d,'SITE_REPORT_RECEIPT',x['attempt_id']) for x in attempts if x['binding']['event_id']==receipt]
            if not any(r and r[-1].get('received') is True for r in reports):reject('LOCAL_CLEANUP_PENDING_TERMINAL_DELIVERY')


def plan(permit,value):
    P.shape(value,{'schema','operation_id','stage','scope_id'})
    P.uuid4(value['operation_id'])
    if value['schema']!=1 or type(value['schema'])is not int or value['stage'] not in ('SETUP_ADMITTED','WORKER_ADMITTED'):reject('RELAY_ADMISSION_PLAN_INVALID')
    if value['scope_id']!=permit.config['relay']['admission']['scope_id']:reject('RELAY_SCOPE_BINDING_MISMATCH')
    return {**value,'binding':binding(permit),'config_sha256':permit.sha,'execution_authority':False}


def commit(d,value):
    validate_plan(d.admission,value)
    return issue_setup(d,value['operation_id']) if value['stage']=='SETUP_ADMITTED' else admit_worker(d,value['scope_id'])


def validate_plan(permit,value):
    P.shape(value,{'schema','operation_id','stage','scope_id','binding','config_sha256','execution_authority'})
    raw={k:value[k] for k in ('schema','operation_id','stage','scope_id')}
    if plan(permit,raw)!=value:reject('RELAY_ADMISSION_PLAN_CHANGED')
    return value


def helper_context(d,stage,action=None):
    """Operation-bound public context, independently revalidated by the helper.

    No dictionary grants authority: the built helper invokes its pinned installed
    controller to re-fetch the actual admitted evidence and read-only journal.
    """
    b=require_setup(d)
    if stage in ('worker','return'):
        _,_,terminal=validate_transport(d)
        if (stage=='return')!=terminal:reject('RELAY_CONTEXT_STAGE')
    elif stage!='setup':reject('RELAY_CONTEXT_STAGE')
    if action is not None:validate_setup(d.admission,action,refresh=False)
    at=P.now_ms()
    return {'schema':1,'nonce':str(uuid.uuid4()),'config':d.admission.config['config_path'],
            'stage':stage,'binding':b,'admission_sha256':d.admission.sha,'envelope':d.envelope,
            'scope_id':d.admission.config['relay']['admission']['scope_id'],'action':action,
            'parent_pid':os.getpid(),'created_at':at,'expires_at':at+10000}


def verify_helper_context(value):
    P.shape(value,{'schema','nonce','config','stage','binding','admission_sha256','envelope','scope_id','action','parent_pid','created_at','expires_at'})
    P.uuid4(value['nonce']);P.integer(value['parent_pid'])
    if value['schema']!=1 or type(value['schema'])is not int:reject('RELAY_CONTEXT_INVALID')
    if not value['created_at']<=P.now_ms()<value['expires_at']<=value['created_at']+10000:reject('RELAY_CONTEXT_EXPIRED')
    from .admission import load_admission
    from .domain import Domain
    permit=load_admission(Path(value['config']))
    if permit.test:reject('PRODUCTION_INJECTION_REJECTED')
    d=Domain.from_admission(permit,read_only=True)
    try:
        b=require_setup(d,refresh=True)
        if b!=value['binding'] or d.envelope!=value['envelope'] or permit.sha!=value['admission_sha256']:reject('RELAY_CONTEXT_CHANGED')
        if value['stage'] in ('worker','return'):
            # The helper asks for a read-only evidence observation while its
            # parent retains the exclusive writer. This reader cannot issue a
            # lease or effect; its response only validates the bound context.
            d.check();_worker_records(d,value['scope_id'],return_only=value['stage']=='return')
        elif value['stage']=='setup':
            if value['action'] is None:reject('RELAY_ACTION_BINDING_REQUIRED')
            validate_setup(permit,value['action'],refresh=False)
        else:reject('RELAY_CONTEXT_STAGE')
        if P.now_ms()>=value['expires_at']:reject('RELAY_CONTEXT_EXPIRED')
        return {'context_sha256':digest(value),'nonce':value['nonce'],'status':'VALIDATED','execution_authority':False}
    finally:d.close()


def context_main():
    """Private nonsecret framed handshake for the pinned native helper only."""
    import sys,select,time
    end=time.monotonic()+10
    def read(n):
        raw=b''
        while len(raw)<n:
            left=end-time.monotonic()
            if left<=0 or not select.select([0],[],[],left)[0]:reject('RELAY_CONTEXT_EXPIRED')
            data=os.read(0,n-len(raw))
            if not data:reject('RELAY_CONTEXT_INCOMPLETE')
            raw+=data
        return raw
    n=int.from_bytes(read(4),'big')
    if not 0<n<=32768:reject('RELAY_CONTEXT_INVALID')
    result=verify_helper_context(R.parse(read(n),limit=32768));raw=R.wire(result)
    sys.stdout.buffer.write(len(raw).to_bytes(4,'big')+raw);sys.stdout.buffer.flush()
    return 0
