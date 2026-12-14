"""Inert setup plans and the dedicated helper's isolated action dispatcher.

Parent-verified owner provenance is preparation evidence, not a production pin
or a consent capability. No function in this module enables live admission.
"""
import hashlib
import os
from pathlib import Path
import re
import uuid
from . import relay as R, relay_pairing as P, native_credentials as N
from .relay_provisioning import Binding,synthetic_binding

INPUT_FIELDS={'schema','binding','device_label','helper_sha256','source_sha256','operation_id','action','purpose','previous_operation_id','owner_evidence','public_reference'}

GATES=('INDEPENDENT_REVIEW_UNPASSED','LIVE_ADMISSION_DISABLED',
       'ACTION_TIME_LOCAL_CONSENT_NOT_GIVEN','REAL_ITEM_ACCESS_NOT_RUN',
       'REMOTE_ENROLLMENT_NOT_RUN','CLOUD_SECURITY_UNCONFIRMED')


def digest(value):
    if type(value)is not str or re.fullmatch('[0-9a-f]{64}',value) is None:raise N.HelperError('SETUP_INVALID_INPUT')
    return value


def owner_preparation(previous_raw,report_raw,*,previous_sha256,report_sha256,binding):
    """Compare exact private coordinator inputs without retrieving identity.

    Hash arguments are approved preparation references, not self-authenticating
    owner authority. Caller fixtures cannot open the native live gate.
    """
    binding.check()
    for raw,expected in ((previous_raw,previous_sha256),(report_raw,report_sha256)):
        if type(raw)is not bytes or len(raw)>16384 or R.sha(raw)!=digest(expected):raise N.HelperError('OWNER_PROVENANCE_MISMATCH')
    previous=R.parse(previous_raw,limit=16384);report=R.parse(report_raw,limit=16384)
    for record in (previous,report):
        for key,value in (('site_id',binding.site_id),('site_origin',binding.site_origin),('site_scoped_owner_id',binding.owner_id)):
            if record.get(key)!=value:raise N.HelperError('OWNER_BINDING_MISMATCH')
        if record.get('pairing_enabled') is not False or record.get('execution_authority') is not False:raise N.HelperError('OWNER_PROVENANCE_MISMATCH')
    if (report.get('prior_private_identity_sha256')!=previous_sha256 or
        report.get('plugin_connection')!='PARENT_VERIFIED' or report.get('owner_identity')!='PARENT_VERIFIED' or
        report.get('production_owner_pin') is not False or report.get('consent_for_actual_credentials_or_keys') is not False):
        raise N.HelperError('OWNER_PROVENANCE_MISMATCH')
    return {'provenance':'PARENT_VERIFIED_PREPARATION','previous_sha256':previous_sha256,
            'report_sha256':report_sha256,'binding_sha256':R.sha(R.wire(binding.identity())),
            'production_owner_pin':False,'execution_authority':False}


def reference_for_key(binding,label,public,*,owner_evidence):
    binding.check();P.label(label);P.b64(public,32)
    P.shape(owner_evidence,{'provenance','previous_sha256','report_sha256','binding_sha256','production_owner_pin','execution_authority'})
    if (owner_evidence['provenance']!='PARENT_VERIFIED_PREPARATION' or owner_evidence['production_owner_pin'] is not False or
        owner_evidence['execution_authority'] is not False or owner_evidence['binding_sha256']!=R.sha(R.wire(binding.identity()))):
        raise N.HelperError('OWNER_BINDING_MISMATCH')
    for key in ('previous_sha256','report_sha256'):digest(owner_evidence[key])
    return P.reference({'site_id':binding.site_id,'site_origin':binding.site_origin,'owner_binding':binding.owner_id,
                        'agent_id':binding.device_id,'device_label':label,'public_key':public,'scope':P.SCOPE})


def plan(value):
    """Exact nonsecret local plan, never an approval receipt or effect call."""
    R.fields(value,INPUT_FIELDS,{'public_input'})
    if type(value['schema'])is not int or value['schema']!=1:raise N.HelperError('SETUP_INVALID_INPUT')
    P.shape(value['binding'],{'uid','site_id','site_origin','owner_id','device_id'})
    binding=Binding(**value['binding']);binding.check();P.label(value['device_label']);P.uuid4(value['operation_id'])
    for key in ('helper_sha256','source_sha256'):digest(value[key])
    action=value['action'];purpose=value['purpose']
    if purpose not in ('device-signing','site-gate') or action not in ('generate','store','replace','status','reconcile','sign-p1','remove','public-key','grant-use','grant-scope','revoke-use'):
        raise N.HelperError('SETUP_INVALID_INPUT')
    if (action in ('generate','public-key','grant-use','grant-scope','revoke-use') and purpose!='device-signing') or (action in ('store','replace') and purpose!='site-gate') or (action=='sign-p1' and purpose!='device-signing'):
        raise N.HelperError('SETUP_INVALID_INPUT')
    previous=value['previous_operation_id']
    if action in ('replace','remove','public-key','revoke-use'):P.uuid4(previous)
    elif previous is not None:raise N.HelperError('SETUP_INVALID_INPUT')
    ref=value['public_reference']
    if ref is not None:
        P.reference(ref)
        expected=reference_for_key(binding,value['device_label'],ref.get('public_key'),owner_evidence=value['owner_evidence'])
        if ref!=expected:raise N.HelperError('OWNER_BINDING_MISMATCH')
    else:
        # Validate owner evidence even before the helper has generated a key.
        reference_for_key(binding,value['device_label'],N.PUBLIC_KEY,owner_evidence=value['owner_evidence'])
    if action in ('sign-p1','grant-use','grant-scope') and ref is None:raise N.HelperError('PINNED_REFERENCE_REQUIRED')
    ActionInput.public(value)
    metadata=binding.metadata();metadata['service']='org.ai-engineering-os.relay.'+purpose+'.v1'
    return {**value,'item':metadata,'status':'PREPARED_DISABLED','execution_authority':False,'pairing':False,
            'gates':list(GATES),'request_commitment_required_at_consent':True,
            'consent_lifetime_ms_max':10000,'remote_revocation_separate':True}


def write_plan(raw,output):
    """Write private binding material to a new owner-only file, never stdout."""
    result=plan(R.parse(raw,limit=16384));data=R.wire(result,limit=16384)+b'\n'
    path=Path(output)
    if not path.is_absolute() or path.parent!=path.parent.resolve():raise N.HelperError('NEW_PRIVATE_PLAN_PATH_REQUIRED')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
    return {'status':'PREPARED_DISABLED','plan_sha256':R.sha(data),'execution_authority':False,'pairing':False,'gates':list(GATES)}


def live_action_guard(domain=None,action_binding=None):
    from .scope import task_context
    if task_context():raise N.HelperError('TASK_CONTEXT_CANNOT_CONSENT')
    if domain is None:raise N.HelperError('LIVE_ADMISSION_DISABLED: RELAY_SETUP_ADMISSION_REQUIRED')
    from .relay_admission import require_setup,validate_setup
    require_setup(domain,refresh=True)
    validate_setup(domain.admission,action_binding,refresh=False)


def apply_live_plan(path,helper,config):
    from .scope import task_context
    if task_context():raise N.HelperError('TASK_CONTEXT_CANNOT_CONSENT')
    from .conversation import read_file
    saved=R.parse(read_file(path),limit=16384);value=plan_input(saved)
    if plan(value)!=saved:raise N.HelperError('SETUP_INVALID_INPUT')
    from .lifecycle import submit
    operation_id=str(uuid.uuid5(uuid.UUID(value['operation_id']),'reconcile')) if value['action']=='reconcile' else value['operation_id']
    operation={'schema_version':1,'operation_id':operation_id,'operation':'credential-action',
               'plan':saved,'helper':str(helper)}
    return submit(config,operation)


def plan_input(saved):
    if type(saved)is not dict or not INPUT_FIELDS <= set(saved):raise N.HelperError('SETUP_INVALID_INPUT')
    return {k:saved[k] for k in INPUT_FIELDS|({'public_input'} if 'public_input' in saved else set())}


class ActionInput:
    """One typed action boundary. Public JSON can contain no secret field.

    Live store/replace collect inside NSSecureTextField in the native foreground
    helper. Only isolated tests may supply a published synthetic value in memory.
    """
    def __init__(self,*,synthetic_value=None,external=None):self._synthetic_value=synthetic_value;self._external=external
    @staticmethod
    def public(value):
        action=value['action'];v=value.get('public_input')
        if action=='sign-p1':
            P.shape(v,{'challenge'});P.challenge(v['challenge'],value['public_reference'],at=P.now_ms())
        elif action in ('grant-use','grant-scope'):
            R.fields(v,{'key_operation_id','gate_operation_id','duration_ms'}|({'authority'} if action=='grant-scope' else set()),{'previous_grant_id'})
            if 'previous_grant_id' in v:P.uuid4(v['previous_grant_id'])
            P.uuid4(v['key_operation_id']);P.uuid4(v['gate_operation_id']);P.integer(v['duration_ms'])
            if not 0<v['duration_ms']<=900000:raise N.HelperError('SETUP_INVALID_INPUT')
        elif v is not None:raise N.HelperError('SETUP_INVALID_INPUT')
        return v
    def prepare(self,session,value):
        action=value['action'];purpose=value['purpose'];key=value['operation_id'];public=self.public(value)
        if action in ('store','replace'):
            if self._external is not None:
                from .relay_provisioning import ExternalInput
                if type(self._external)is not ExternalInput:raise N.HelperError('PRIVATE_INPUT_REJECTED')
                secret=self._external.consume(value)
                return session.prepare_external_input(action,purpose,key,secret,previous_operation_id=value['previous_operation_id'])
            return session.prepare_private(action,purpose,key,previous_operation_id=value['previous_operation_id'],synthetic_value=self._synthetic_value)
        if self._synthetic_value is not None:raise N.HelperError('PRIVATE_INPUT_REJECTED')
        args={}
        if action in ('remove','revoke-use'):args['previous_operation_id']=value['previous_operation_id']
        if action=='public-key':args['key_operation_id']=value['previous_operation_id']
        if action=='sign-p1':
            args={'reference':value['public_reference'],'challenge':public['challenge']}
            if type(session)is N.SyntheticActionSession:args['at']=P.now_ms()
        if action in ('grant-use','grant-scope'):args={**public,'public_key':value['public_reference']['public_key']}
        return session.prepare(action,purpose,key,**args)


def execute_prepared(domain,session,saved,*,action_input=None):
    """Shared public setup action consumer with the same native dispatcher."""
    if type(session)is N.LocalActionSession:live_action_guard(domain,plan_input(saved))
    elif type(session)is not N.SyntheticActionSession or domain.mode!='TEST_ONLY' or not domain.admission.test:
        raise N.HelperError('SYNTHETIC_ADMISSION_REQUIRED')
    domain.check();domain.require_writer();value=plan_input(saved)
    if plan(value)!=saved:raise N.HelperError('SETUP_INVALID_INPUT')
    if value['binding']!=session.binding.identity() or value['helper_sha256']!=session.helper_sha256:raise N.HelperError('CREDENTIAL_BINDING_MISMATCH')
    from importlib.resources import files
    if value['source_sha256']!=R.sha(files('bridge.mac_local').joinpath('data/native/CredentialHelper.swift').read_bytes()):raise N.HelperError('HELPER_IDENTITY_REJECTED')
    if action_input is None:action_input=ActionInput()
    if type(action_input)is not ActionInput:raise N.HelperError('PRIVATE_INPUT_REJECTED')
    if domain.admission.config.get('relay',{}).get('schema')==2:
        from .relay_admission import require_setup,validate_setup
        require_setup(domain);validate_setup(domain.admission,value,refresh=False)
    journal=N.MutationJournal(domain,session);action=value['action'];key=value['operation_id']
    if action=='remove' and domain.admission.config.get('relay',{}).get('schema')==2:
        from .relay_admission import cleanup_allowed
        cleanup_allowed(domain)
    if action=='grant-scope':
        from .native_runtime import scope_authority
        from .relay_admission import get_scope
        if value['public_input']['authority']!=scope_authority(domain,get_scope(domain),value['public_reference']):raise N.HelperError('CREDENTIAL_AUTHORITY_CHANGED')
    if action=='reconcile':return journal.reconcile(key)
    if action=='public-key':
        prior=journal.rows('CREDENTIAL_RECEIPT',value['previous_operation_id'])
        intent=journal.rows('CREDENTIAL_INTENT',value['previous_operation_id'])
        if not prior or not intent or intent[0]['action']!='generate':raise N.HelperError('ORIGINAL_OPERATION_REQUIRED')
    prepared=action_input.prepare(session,value)
    result=journal.apply_prepared(prepared) if action in ('generate','store','replace','remove','grant-use','grant-scope','revoke-use') else session.consume(prepared)
    if action=='public-key':
        result={**result,'public_reference':reference_for_key(session.binding,value['device_label'],result['public_key'],owner_evidence=value['owner_evidence']),
                'key_operation_id':value['previous_operation_id'],'execution_authority':False}
    if action in ('grant-use','grant-scope'):
        from .native_runtime import save_use_binding
        save_use_binding(domain,session,value,result)
    if action=='revoke-use' and domain.admission.config.get('relay',{}).get('schema')==2:
        from .relay_admission import withdraw_scope
        withdraw_scope(domain,domain.admission.config['relay']['admission']['scope_id'],'LOCAL_WITHDRAW')
    return result


def synthetic_input(helper_sha256='0'*64,source_sha256='1'*64):
    binding=synthetic_binding()
    old={'site_id':binding.site_id,'site_origin':binding.site_origin,'site_scoped_owner_id':binding.owner_id,'pairing_enabled':False,'execution_authority':False}
    raw=R.wire(old)
    report={**old,'prior_private_identity_sha256':R.sha(raw),'plugin_connection':'PARENT_VERIFIED','owner_identity':'PARENT_VERIFIED',
            'production_owner_pin':False,'consent_for_actual_credentials_or_keys':False}
    report_raw=R.wire(report)
    evidence=owner_preparation(raw,report_raw,previous_sha256=R.sha(raw),report_sha256=R.sha(report_raw),binding=binding)
    return {'schema':1,'binding':binding.identity(),'device_label':'Synthetic Mac','helper_sha256':helper_sha256,'source_sha256':source_sha256,
            'operation_id':str(uuid.uuid4()),'action':'generate','purpose':'device-signing','previous_operation_id':None,
            'owner_evidence':evidence,'public_reference':None}


