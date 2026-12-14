"""Installed foreground entrances to the existing native submission controller."""
from pathlib import Path
import uuid
from .local import Rejected

COMMANDS={'relay-admission-plan','relay-admission-commit','credential-ingress','pairing-prepare',
          'pairing-receive','pairing-attest','pairing-dispatch','pairing-inspect','credential-scope','credential-context-check'}


def parser(commands):
    for name in sorted(COMMANDS):
        sub=commands.add_parser(name)
        if name=='credential-context-check':continue
        sub.add_argument('--config',type=Path,required=True)
        if name in ('relay-admission-plan','pairing-prepare','credential-scope'):sub.add_argument('--input',type=Path,required=True)
        if name in ('relay-admission-plan','pairing-prepare'):sub.add_argument('--output',type=Path,required=True)
        if name in ('relay-admission-commit','credential-ingress'):sub.add_argument('--plan',type=Path,required=True)
        if name in ('credential-ingress','credential-scope'):sub.add_argument('--helper',type=Path,required=True)
        if name in ('pairing-receive','pairing-attest','pairing-dispatch','pairing-inspect'):sub.add_argument('--operation-id',required=True)
        if name=='pairing-prepare':sub.add_argument('--action',choices=('challenge','enroll','status','revoke'),required=True)


def read(path):
    from . import relay as R
    from .conversation import read_file
    return R.parse(read_file(path),limit=1048576)


def action_input(kind,value):
    from . import relay_pairing as P, relay_admission as A, native_setup as S
    fields={'operation_id','scope','setup_plan'} if kind=='credential-scope' else {'operation_id','reference','request','challenge','decision'}
    P.shape(value,fields);P.uuid4(value['operation_id'])
    if kind=='credential-scope':
        P.shape(value['scope'],A.SCOPE)
        if S.plan(S.plan_input(value['setup_plan']))!=value['setup_plan']:raise Rejected('SETUP_INVALID_INPUT')
    else:
        P.reference(value['reference']);P.shape(value['decision'],{'issue_id','comment_id','sha256'})
        if type(value['request'])is not dict:raise Rejected('P1_INVALID_INPUT')
    return value


def output_new(path,value):
    from . import relay as R
    import os
    path=Path(path)
    if not path.is_absolute() or path.parent!=path.parent.resolve():raise Rejected('NEW_PRIVATE_PLAN_PATH_REQUIRED')
    raw=R.wire(value,limit=1048576)+b'\n'
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return {'status':'PREPARED','sha256':R.sha(raw),'execution_authority':False}


def parent_channel(permit,operation_id,phase,*,isolated_submit=None):
    """Common public controller; tests replace only external runtime boundaries."""
    from . import relay as R, relay_admission as A, relay_pairing as P
    if phase not in ('dispatch','attest','receive'):raise Rejected('P1_CHANNEL_PHASE_INVALID')
    P.uuid4(operation_id)
    if isolated_submit is not None and not permit.test:raise Rejected('P1_PRODUCTION_INJECTION_REJECTED')
    from .lifecycle import submit
    def execute(operation):
        if isolated_submit is not None:return isolated_submit(operation)
        return submit(Path(permit.config['config_path']),operation)['result']
    if phase=='dispatch':
        key=str(uuid.uuid5(uuid.UUID(operation_id),'parent-tool-dispatch'))
        return execute({'schema_version':1,'operation_id':key,'operation':'relay-pairing-dispatch','parent_operation_id':operation_id})
    from .domain import Domain
    d=Domain.from_admission(permit,read_only=True)
    try:
        original=A.rows(d,'P1_HANDOFF',operation_id)
        if len(original)!=1:raise Rejected('P1_ORIGINAL_OPERATION_REQUIRED')
        expected=P.mcp_request(original[0])
    finally:d.close()
    def consume(frame):
        if {k:frame[k] for k in ('tool','arguments')}!=expected:raise Rejected('P1_TOOL_BINDING_MISMATCH')
        # Native observation identity never allocates another remote operation.
        key=str(uuid.uuid5(uuid.UUID(operation_id),'pairing-'+phase+R.sha(R.wire(frame['wrapper'],limit=8192))))
        return execute({'schema_version':1,'operation_id':key,
            'operation':'relay-pairing-observe' if phase=='attest' else 'relay-pairing-receive',
            'parent_operation_id':operation_id,'wrapper':frame['wrapper'],'observation_ref':frame['observation_ref']})
    return P.receive_mcp(operation_id,consume)


def main(a):
    from . import relay_admission as A, relay_pairing as P, native_setup as S
    from .installation import require_entry
    require_entry()
    if a.verb=='credential-context-check':return A.context_main()
    from .scope import task_context
    if task_context():raise Rejected('Task context cannot operate relay')
    from .admission import load_admission
    permit=load_admission(a.config)
    if a.verb=='relay-admission-plan':return output_new(a.output,A.plan(permit,read(a.input)))
    if a.verb in ('pairing-dispatch','pairing-receive','pairing-attest'):
        return parent_channel(permit,a.operation_id,a.verb.removeprefix('pairing-'))
    if a.verb=='pairing-inspect':
        from .domain import Domain
        d=Domain.from_admission(permit,read_only=True)
        try:
            P.uuid4(a.operation_id)
            from .conversation import rows
            return {'operation_id':a.operation_id,'intent':bool(rows(d,'P1_HANDOFF',a.operation_id)),
                    'observations':len(rows(d,'P1_OBSERVATION',a.operation_id)),'remote_call':'NOT_PERFORMED','execution_authority':False}
        finally:d.close()
    from .lifecycle import submit
    if a.verb=='relay-admission-commit':
        p=A.validate_plan(permit,read(a.plan));operation={'schema_version':1,'operation_id':p['operation_id'],'operation':'relay-admit','plan':p}
    elif a.verb=='pairing-prepare':
        p=action_input('relay-pairing',read(a.input));operation={'schema_version':1,'operation_id':p['operation_id'],'operation':'relay-pairing','action':a.action,'input':p}
    elif a.verb=='credential-scope':
        p=action_input('credential-scope',read(a.input));operation={'schema_version':1,'operation_id':p['operation_id'],'operation':'credential-scope','input':p,'helper':str(a.helper)}
    elif a.verb=='credential-ingress':
        saved=read(a.plan);value=S.plan_input(saved)
        if S.plan(value)!=saved:raise Rejected('SETUP_INVALID_INPUT')
        A.validate_setup(permit,value)
        if str(a.helper)!=permit.config['relay']['admission']['helper']:raise Rejected('RELAY_HELPER_CHANGED')
        from .relay_provisioning import receive_ingress
        operation={'schema_version':1,'operation_id':value['operation_id'],'operation':'credential-action','plan':saved,'helper':str(a.helper)}
        return receive_ingress(saved,lambda private:submit(a.config,operation,private_input=private))
    else:raise Rejected('Unsupported relay command')
    result=submit(a.config,operation)
    return output_new(a.output,result) if a.verb=='pairing-prepare' else result


def execute(d,operation,*,private_input=None):
    from . import relay_pairing as P, relay_admission as A, native_setup as S, native_credentials as N
    verb=operation['operation']
    if verb=='relay-admit':return A.commit(d,operation['plan'])
    if verb=='relay-pairing-dispatch':return P.Journal(d).dispatch(operation['parent_operation_id'])
    if verb=='relay-pairing-observe':
        if operation['observation_ref'] is not None:raise Rejected('P1_OBSERVATION_CONFLICT')
        client=getattr(d,'parent_observation_client',None) if d.admission.test else None
        return P.attest_mcp(d,operation['parent_operation_id'],operation['wrapper'],client=client)
    if verb=='relay-pairing-receive':return P.consume_mcp(d,operation['parent_operation_id'],operation['wrapper'],operation['observation_ref'])
    if verb=='relay-pairing':
        v=action_input('relay-pairing',operation['input'])
        if v['operation_id']!=operation['operation_id']:raise Rejected('P1_OPERATION_CONFLICT')
        return P.Journal(d).prepare(operation['operation_id'],operation['action'],v['reference'],v['request'],challenge_value=v['challenge'],decision=v['decision'])
    if verb=='credential-scope':
        v=action_input('credential-scope',operation['input'])
        A.save_scope(d,v['scope']);value=S.plan_input(v['setup_plan'])
        if value['action']!='grant-scope' or value['operation_id']!=operation['operation_id']:raise Rejected('RELAY_SCOPE_INVALID')
        from .native_runtime import scope_authority
        if value['public_input']['authority']!=scope_authority(d,v['scope'],value['public_reference']):raise Rejected('CREDENTIAL_AUTHORITY_CHANGED')
        saved=v['setup_plan']
    else:saved=operation['plan'];value=S.plan_input(saved)
    expected=str(uuid.uuid5(uuid.UUID(value['operation_id']),'reconcile')) if value['action']=='reconcile' else value['operation_id']
    if expected!=operation['operation_id']:raise Rejected('OPERATION_CONFLICT')
    if not d.admission.test:S.live_action_guard(d,value)
    else:A.validate_setup(d.admission,value,refresh=False)
    policy=d.admission.config['relay']['admission']
    if str(operation['helper'])!=policy['helper']:raise Rejected('RELAY_HELPER_CHANGED')
    from .relay_provisioning import Binding
    if d.admission.test:
        fixture=getattr(d,'credential_fixture',None)
        if type(fixture)is not N.SyntheticItemStore:raise Rejected('SYNTHETIC_ADMISSION_REQUIRED')
        context=fixture.session(reference=value['public_reference'],label=value['action'])
    else:
        context=N.LocalActionSession(operation['helper'],value['helper_sha256'],Binding(**value['binding']),
                                     reference=value['public_reference'],domain=d,action_plan=value)
    prepared_input=private_input if d.admission.test and type(private_input)is S.ActionInput else S.ActionInput(external=private_input)
    with context as session:return S.execute_prepared(d,session,saved,action_input=prepared_input)
