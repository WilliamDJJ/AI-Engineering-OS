"""Explicit active-conversation adapter. Local knowledge is never member authority.

The shared plan flock serializes document edits, cancellation intents and the
SQLite CHAT_EFFECT_START commit. That commit is the possible-effect linearization
point; a later edit cannot undo it. Restart can reconcile, never launch it again.
"""
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from pathlib import Path
import argparse
import datetime as dt
import json
import os
import sys
import time
import threading
import sqlite3
import uuid

from .local import Tree, Rejected, fields, strict_json, canonical_uuid, now, render_spec, validate_discussion
from .desktop import Plans, spec_sha
from .fs_identity import persistent
from .protocol.handoff import HandoffConflictError
from .protocol.rendering import canonical_json_bytes as encode, content_sha256 as sha

LOCK='.ai/desktop-plans/.writer.lock'
SOURCE='AIEB-CHAT-SOURCE-V1'
_claim=ContextVar('chat_effect_claim',default=None)


class InvocationClaim:
    """Shared object across copied contexts; consume once, never restore on error.

    Only the reserving writer thread may use the claim. The lock also makes
    consumption/revocation atomic with copied-context/reentrant attempts.
    """
    def __init__(self,domain,key,record):
        self.domain=domain;self.key=key;self.record=record
        self.owner=(os.getpid(),threading.get_ident());self.lock=threading.Lock()
        self.active=True;self.used=False
    def consume(self):
        with self.lock:
            if not self.active or self.used or (os.getpid(),threading.get_ident())!=self.owner:
                raise Rejected('Invocation claim is consumed, expired or belongs to another writer thread')
            self.used=True
    def revoke(self):
        with self.lock:self.active=False


class ScopeChanged(Rejected):
    """An observed plan revision differs: only new explicit scope can authorize it."""



def digest(value):return sha(encode(value))
def uid(namespace,value):return str(uuid.uuid5(uuid.UUID(namespace),digest(value)))
def hash_value(value):
    if not isinstance(value,str) or len(value)!=64 or any(c not in '0123456789abcdef' for c in value):raise Rejected('Exact SHA-256 required')
    return value

def receipt_binding(receipt, recovery_origin):
    """Return the durable fields of a verified lifecycle observation."""
    fields(receipt, {'operation_id', 'result', 'operation_result_sha256', 'resumed', 'revision', 'at'},
           {'reconstructed', 'reconstruction_origin'})
    stamp = receipt['at']
    if not isinstance(stamp, str) or not 1 <= len(stamp) <= 64:
        raise Rejected('Lifecycle receipt requires a UTC observation time')
    try:
        parsed = dt.datetime.fromisoformat(stamp)
    except ValueError as error:
        raise Rejected('Invalid lifecycle observation time') from error
    if parsed.utcoffset() != dt.timedelta(0):
        raise Rejected('Lifecycle observation time must be UTC')
    if 'reconstruction_origin' in receipt and (not receipt.get('reconstructed') or receipt['reconstruction_origin'] != recovery_origin):
        raise Rejected('Lifecycle reconstruction proof differs')
    if 'reconstructed' in receipt and (receipt['reconstructed'] is not True or recovery_origin is None):
        raise Rejected('Lifecycle receipt reconstruction has no recovery origin')
    return {k: receipt[k] for k in ('operation_id', 'result', 'operation_result_sha256', 'resumed', 'revision')}


def read_file(path):
    path=Path(path)
    if not path.is_absolute():raise Rejected('Absolute owned input path required')
    return Tree(path.parent).read(path.name)

class ReturnCapabilityUnavailable(Rejected):
    def __init__(self,capability):
        self.capability=capability
        super().__init__('No supported authorized unattended return connection or verified exact target; no work released')


def frontend_capability(origin,root):
    """Read-only public protocol capability, never host authentication/discovery.

    Existing ACTIVE_TURN is an explicit request for local command output. A surface
    name or caller's ID cannot establish a callback connection or delivery proof.
    """
    fields(origin,{'schema','surface','conversation_id','turn_id','item_id','project','route'})
    if type(origin['schema'])is not int or origin['schema']!=1 or origin['surface'] not in ('CODEX_LOCAL','CODEX_CLI','WORK_LOCAL'):raise Rejected('Original local frontend identity required')
    for key in ('conversation_id','turn_id','item_id'):
        val=origin[key]
        if val is None and key!='conversation_id':continue
        if not isinstance(val,str) or not val.strip() or len(val)>256:raise Rejected('Observed origin identity required')
    if origin['project']!=persistent(Path(root)):raise Rejected('Origin belongs to another project')
    if origin['route'] not in ('ACTIVE_TURN','UNATTENDED'):raise Rejected('Unknown return route; no implicit active-turn substitution')
    return {'schema':1,'requested_route':origin['route'],'origin_sha256':digest(origin),
            'active_turn_protocol':'LOCAL_CLI_STDOUT_ONLY','host_invocation':'NOT_VERIFIED_BY_CLI',
            'origin_evidence':'CALLER_ATTESTED_IDS_AND_VERIFIED_LOCAL_PROJECT',
            'unattended':{'available':False,'authorized_connection':None,'exact_target_verified':False},
            'release_permitted_by_return_capability':origin['route']=='ACTIVE_TURN',
            'authority':'NONE; independent source/member/admission checks still required',
            'next_action':'Remain in the exact active originating session with authorized local tools; explicitly choose that flow or hold. No callback, private parent tool or alternate destination is provided.'}


def origin_check(origin,root):
    if origin.get('schema')==2:
        from .relay import cloud_origin
        return cloud_origin(origin,root)
    capability=frontend_capability(origin,root)
    if not capability['release_permitted_by_return_capability']:raise ReturnCapabilityUnavailable(capability)
    return origin


def render_plan(discussion,outline):
    if not isinstance(outline,list) or not outline or len(outline)>100 or any(not isinstance(v,str) or not v.strip() or len(v)>10000 for v in outline):raise Rejected('Agreed implementation outline required')
    return ('# Implementation plan: '+discussion['title']+'\n\n## Agreed steps\n\n'+
            '\n'.join(f'{i+1}. {s}' for i,s in enumerate(outline))+'\n\n'+
            '\n\n'.join('## '+title+'\n\n'+('\n'.join('- '+v for v in discussion[key]) or 'None recorded.') for key,title in [('acceptance_criteria','Acceptance checks'),('non_goals','Non-goals'),('open_questions','Unresolved questions')])+'\n').encode()


class Conversation:
    def __init__(self,root):
        self.plans=Plans(root);self.root=self.plans.root;self.tree=self.plans.tree
    def read(self,rel):return strict_json(self.tree.read(rel))
    def write(self,rel,value):self.tree.write(rel,encode(value))
    def base(self,sid):return '.ai/conversation/submissions/'+canonical_uuid(sid)
    def summary(self,value,origin,intent_id,*,plan_id=None,expected_revision=None,expected_spec_sha256=None,expected_plan_sha256=None,checkpoint=lambda _:None):
        fields(value,{'discussion','outline'});validate_discussion(value['discussion']);planraw=render_plan(value['discussion'],value['outline']);origin_check(origin,self.root)
        intent_id=canonical_uuid(intent_id);pid=canonical_uuid(plan_id or intent_id)
        requested={'input':value,'origin':origin,'plan_id':pid,'expected_revision':expected_revision,'expected_spec_sha256':expected_spec_sha256,'expected_plan_sha256':expected_plan_sha256}
        rel='.ai/conversation/summaries/'+intent_id+'.json'
        with self.tree.lock(LOCK):
            self.plans.verify()
            if self.tree.path(rel).exists():
                intent=self.read(rel)
                if intent['requested']!=requested:raise Rejected('Summary intent reused with changed input')
            else:
                exists=self.tree.path(self.plans.prefix(pid)).exists()
                events=self.plans.events(pid) if exists else []
                if events:
                    current=self.documents(pid)
                    if (expected_revision,expected_spec_sha256,expected_plan_sha256)!=(current['revision'],current['spec_sha256'],current['plan_sha256']):raise Rejected('Edit requires exact current revision and both hashes')
                    revision=current['revision']+(current['discussion_sha256']!=digest(value['discussion']) or current['plan_sha256']!=sha(planraw))
                else:
                    if any(v is not None for v in (expected_revision,expected_spec_sha256,expected_plan_sha256)):raise Rejected('Absent plan cannot have a prior revision')
                    revision=1
                intent={'schema':1,'requested':requested,'revision':revision,'event_count':len(events),'at':now()}
                self.write(rel,intent);checkpoint('summary:intent')
            revision=intent['revision'];events=self.plans.events(pid) if self.tree.path(self.plans.prefix(pid)).exists() else []
            revisions=[e for e in events if e['kind'] in ('plan','change') and e['revision']==revision]
            if not revisions:
                if len(events)!=intent['event_count']:raise Rejected('Interrupted summary has a conflicting head')
                self.plans.append(pid,events,'change' if events else 'plan',revision,discussion=value['discussion'],spec_sha256=spec_sha(value['discussion']))
                checkpoint('summary:event')
            elif len(revisions)!=1 or revisions[0]['discussion']!=value['discussion']:raise Rejected('Summary event conflicts')
            base=f'.ai/plan-documents/{pid}/r{revision}'
            manifest={'schema':1,'renderer':1,'plan_id':pid,'revision':revision,'previous_revision':revision-1 or None,'discussion_sha256':digest(value['discussion']),'spec_sha256':spec_sha(value['discussion']),'plan_sha256':sha(planraw),'project':self.plans.identity}
            self.tree.write(base+'/spec.md',render_spec(value['discussion']));checkpoint('summary:spec')
            self.tree.write(base+'/plan.md',planraw);checkpoint('summary:plan')
            self.write(base+'/manifest.json',manifest);checkpoint('summary:manifest')
            return {**manifest,'state':'DRAFT','spec_path':str(self.tree.path(base+'/spec.md')),'plan_path':str(self.tree.path(base+'/plan.md')),'provider_effects':0}
    def documents(self,pid,revision=None,*,current=True):
        events=self.plans.events(pid);view=self.plans.view(events)
        revision=view['revision'] if revision is None else revision
        base=f'.ai/plan-documents/{canonical_uuid(pid)}/r{revision}';m=self.read(base+'/manifest.json')
        fields(m,{'schema','renderer','plan_id','revision','previous_revision','discussion_sha256','spec_sha256','plan_sha256','project'})
        ev=[e for e in events if e['kind'] in ('plan','change') and e['revision']==revision]
        if len(ev)!=1 or m['schema']!=1 or m['renderer']!=1 or m['project']!=self.plans.identity or m['plan_id']!=pid or m['revision']!=revision or m['previous_revision']!=(revision-1 or None):raise Rejected('Incomplete document identity')
        if m['discussion_sha256']!=digest(ev[0]['discussion']) or self.tree.read(base+'/spec.md')!=render_spec(ev[0]['discussion']) or m['spec_sha256']!=sha(self.tree.read(base+'/spec.md')) or m['plan_sha256']!=sha(self.tree.read(base+'/plan.md')):raise Rejected('Document bytes changed')
        if current and revision!=view['revision']:raise ScopeChanged('Submitted plan revision has changed')
        if current and view['state']=='CANCELLED':raise Rejected('Submitted plan is cancelled')
        self.plans.verify();return m
    def envelope(self,sid):return self.read(self.base(sid)+'/envelope.json')
    def journal(self,sid,kind,data):
        # This lock is never held while opening a native controller or waiting for engineering.
        with self.tree.lock('.ai/conversation/.writer.lock'):
            return self._append_event(sid, self.events(sid), kind, data)

    def _append_event(self, sid, events, kind, data):
        if events and events[-1]['kind'] == kind and events[-1]['data'] == data:
            return events[-1]
        value = {'schema': 1, 'sequence': len(events) + 1,
                 'previous': digest(events[-1]) if events else None, 'kind': kind, 'data': data}
        self.write(self.base(sid) + f'/events/{len(events) + 1:08d}.json', value)
        events.append(value)
        return value

    def project_preparation(self, sid, receipts):
        if not receipts:
            return
        with self.tree.lock('.ai/conversation/.writer.lock'):
            events = self.events(sid)
            for receipt, recovery_origin in receipts:
                expected = encode(receipt_binding(receipt, recovery_origin))
                matches = [event['data'] for event in events if event['kind'] == 'NATIVE_RESULT'
                           and event['data'].get('operation_id') == receipt['operation_id']]
                if not matches:
                    self._append_event(sid, events, 'NATIVE_RESULT', receipt)
                elif any(encode(receipt_binding(previous, recovery_origin)) != expected
                         for previous in matches):
                    raise Rejected('Conversation receipt differs from the completed lifecycle submission')

    def events(self,sid):
        directory=self.tree.path(self.base(sid)+'/events');values=[]
        if not directory.exists():return values
        names=sorted(p.name for p in directory.iterdir())
        if len(names)>10000:raise Rejected('Bounded submission history required')
        for name in names:
            if name!=f'{len(values)+1:08d}.json':raise Rejected('Unknown submission projection')
            v=self.read(self.base(sid)+'/events/'+name)
            if v['sequence']!=len(values)+1 or v['previous']!=(digest(values[-1]) if values else None):raise Rejected('Submission projection chain differs')
            values.append(v)
        return values
    def cancel_intent_locked(self,e,source,ref):
        # Caller owns LOCK after genuine member confirmation. This immutable local
        # withdrawal is independently conservative while the native writer queues.
        source_check(source,e['origin'],'aios-cancel')
        self.write(self.base(e['submission_id'])+'/cancel-source.json',source)
        self.write(self.base(e['submission_id'])+'/control-sources/'+digest(source)+'.json',source)
        self.write(self.base(e['submission_id'])+'/cancel.json',{'decision':ref,'source_sha256':digest(source),'envelope_sha256':digest(e)})
    def inspect(self,sid,origin):
        e=self.envelope(sid);origin_check(origin,self.root)
        if e['origin']!=origin:raise Rejected('Return target differs from original conversation')
        history=self.events(sid)
        return {'submission_id':sid,'origin':origin,'envelope_sha256':digest(e),'checkpoint':history[-1] if history else None,'events':len(history),'callback':'UNAVAILABLE','provider_effects':0}
    def make_return(self,e,state,body,details):
        sid=e['submission_id'];canonical_uuid(sid)
        if state not in ('PUBLISHED_BACKLOG','RUNNING','HUMAN_BLOCKER','READY_FOR_HUMAN_REVIEW','CANCELLED','LATE_AFTER_CANCEL','OUTCOME_UNKNOWN','RETRYABLE_ERROR','RECONCILIATION_REQUIRED','REPAIR_REQUIRED','HELD'):raise Rejected('Unsupported return state')
        if state=='HUMAN_BLOCKER':
            required={'failed_observation','last_commit','unresolved_attempt','required_action','actor','resume_command'}
            if e.get('schema')==2:required.add('blocker_kind')
            fields(details,required)
            if e.get('schema')==2 and details['blocker_kind'] not in ('credential','decision','permission','manual_action'):raise Rejected('Typed cloud blocker kind required')
            if any(not isinstance(x,str) or not x for x in details.values()):raise Rejected('Concrete blocker and resume point required')
        identities={'issue_id':None,'run_ids':[],'handoff':None}
        for event in self.events(sid):
            if event['kind'] not in ('NATIVE_RESULT', 'CURRENT_NATIVE_READBACK'):continue
            result=event['data'].get('result',event['data'])
            if result.get('issue_id'):identities['issue_id']=result['issue_id']
            if result.get('confirmed_run_ids'):identities['run_ids']=result['confirmed_run_ids']
            if result.get('handoff'):identities['handoff']=result['handoff']
        raw=body.encode();key=uid(sid,{'state':state,'body':sha(raw),'details':details,'identities':identities});base='.ai/conversation/returns/'+key
        value={'schema':1,'return_id':key,'origin':e['origin'],'submission_id':sid,'plan':e['plan'],'request_id':e['request_id'],'state':state,'payload_sha256':sha(raw),'body_relative':base+'/body.md','identities':identities,'details':details,'delivery':'PENDING'}
        self.tree.write(base+'/body.md',raw);self.write(base+'/manifest.json',value)
        self.journal(sid,'RETURN_PENDING',value);return value
    def read_return(self,rid,origin):
        base='.ai/conversation/returns/'+canonical_uuid(rid)
        manifest=self.read(base+'/manifest.json');origin_check(origin,self.root)
        if manifest['origin']!=origin:raise Rejected('Return origin differs')
        body=self.tree.read(manifest['body_relative'])
        if sha(body)!=manifest['payload_sha256']:raise Rejected('Return bytes changed')
        accepted=self.tree.path(base+'/acceptance.json').exists()
        if accepted:
            expected={'schema':1,'return_id':rid,'payload_sha256':manifest['payload_sha256'],'origin':origin,'acceptance_kind':'ACTIVE_FRONTEND_CONSUMED','state':'ACCEPTED','delivery':'UNKNOWN_UNTIL_EXACT_DESTINATION_RECEIPT'}
            if self.read(base+'/acceptance.json')!=expected:raise Rejected('Return acceptance differs')
        return {'manifest':manifest,'body':body.decode(),'local_entry_acknowledged':accepted,
                'original_entry_consumed':accepted and origin.get('schema')==1,
                'original_entry_consumption':'UNVERIFIED' if origin.get('schema')==2 else 'LOCAL_CALLER_ACK' if accepted else 'UNCONFIRMED',
                'visibility':'UNCONFIRMED','execution_authority':False}

    def accept_return(self,rid,h,origin):
        if origin.get('schema')==2:raise Rejected('Cloud returns require their authenticated original delivery receipt')
        base='.ai/conversation/returns/'+canonical_uuid(rid);m=self.read(base+'/manifest.json');origin_check(origin,self.root)
        if m['origin']!=origin or h!=m['payload_sha256'] or sha(self.tree.read(base+'/body.md'))!=h:raise Rejected('Return origin or payload mismatch')
        value={'schema':1,'return_id':rid,'payload_sha256':h,'origin':origin,'acceptance_kind':'ACTIVE_FRONTEND_CONSUMED','state':'ACCEPTED','delivery':'UNKNOWN_UNTIL_EXACT_DESTINATION_RECEIPT'}
        self.write(base+'/acceptance.json',value);return value


def source_check(source,origin,kind):
    if source.get('schema')==2:
        from .relay import cloud_source
        return cloud_source(source,origin,kind)
    fields(source,{'schema','kind','role','content','message_id','capture_id','explicit_command','origin_sha256','host_readback'})
    if type(source['schema'])is not int or source['schema']!=1 or source['kind']!='ACTIVE_TURN_ATTESTATION' or source['role']!='user' or source['explicit_command']!=kind or source['origin_sha256']!=digest(origin):raise Rejected('Explicit original user command attestation required')
    # No host exact-item reader is installed. Arbitrary claimed HOST_READBACK is not evidence.
    if source['host_readback'] is not None:raise Rejected('No supported host reader configured')
    if source['message_id'] is not None and source['message_id']!=origin['item_id']:raise Rejected('User item identity differs')
    canonical_uuid(source['capture_id'])
    if not isinstance(source['content'],str) or not source['content'].strip() or len(source['content'].encode())>64000:raise Rejected('Exact bounded user-message bytes required')


def validate_envelope(c,e,domain,*,current=True):
    return _validate_envelope(c, e, domain.admission, domain.envelope, current=current,
                              relay_session=getattr(domain, 'relay_session', None))


def _validate_envelope(c, e, p, expected_domain, *, current, relay_session=None):
    fields(e,{'schema','submission_id','origin','source','plan','request_id','domain','admission_sha256','revision','package_sha256','target','actions','limits','cancel_policy','final_boundary'})
    if type(e['schema'])is not int or e['schema'] not in (1,2):raise Rejected('Submission version required')
    if (e['schema']==2)!=(e['origin'].get('schema')==2) or (e['schema']==2)!=(e['source'].get('schema')==2):raise Rejected('Mixed source/envelope schema')
    if e['schema']==2:
        if relay_session is None:
            raise Rejected('Relay requires current admitted normalized consumer')
        relay_session.validate(c, e)
    canonical_uuid(e['submission_id']);origin_check(e['origin'],c.root);source_check(e['source'],e['origin'],'aios-submit')
    fields(e['plan'],{'schema','renderer','plan_id','revision','previous_revision','discussion_sha256','spec_sha256','plan_sha256','project'})
    if type(e['plan']['revision'])is not int or e['plan']['revision']<1 or type(e['revision'])is not int:raise Rejected('Exact integer revision required')
    fields(e['domain'],{'domain_id','generation'})
    if type(e['domain']['generation'])is not int:raise Rejected('Exact integer generation required')
    m=c.documents(e['plan']['plan_id'],e['plan']['revision'],current=current)
    if e['plan']!=m or e['request_id']!=uid(m['plan_id'],{k:m[k] for k in ('revision','spec_sha256','plan_sha256')}):raise Rejected('Exact document-bound request required')
    if e['domain']!=expected_domain or e['admission_sha256']!=p.sha or e['revision']!=p.config.get('revision',0) or e['package_sha256']!=p.config['source_sha256']:raise Rejected('Submission runtime/admission changed; no automatic rebinding')
    if not isinstance(e['actions'],list) or e['actions'] not in (['publish'],['publish','execute'],['register','publish'],['register','publish','execute'],['promote','publish'],['promote','publish','execute']):raise Rejected('One explicit bounded workflow required')
    fields(e['limits'],{'objects','runs'})
    for v in e['limits'].values():
        if v is not None and (type(v)is not int or v<1):raise Rejected('Supplied limits must be positive or explicitly absent')
    minimum_objects=3 if 'promote' in e['actions'] else 1
    if e['limits']['objects'] is not None and e['limits']['objects']<minimum_objects:raise Rejected('Authorized object ceiling is below this exact workflow')
    if e['limits']['runs'] is not None and 'execute' in e['actions']:raise Rejected('A supplied remote total-run ceiling needs a supported enforcing squad contract; none is exposed by this adapter')
    if e['cancel_policy']!='WITHDRAW_UNSTARTED_RECONCILE_STARTED' or e['final_boundary']!='READY_FOR_HUMAN_REVIEW':raise Rejected('Unapproved final/cancellation boundary')
    t=e['target'];fields(t,{'mode','root','project_id','folder'})
    if t['mode'] not in ('registered','existing_project','new_idea'):raise Rejected('Explicit project mode required')
    if t['mode']=='new_idea':
        if 'promote' not in e['actions'] or t['project_id'] is not None or not isinstance(t['folder'],str):raise Rejected('Explicit promotion destination required')
        from .domain import checked_path
        if t['root']!=str(checked_path(p.layout.desktop/t['folder'],exists=False)):raise Rejected('Promotion destination differs')
    elif t['root']!=str(c.root) or t['folder'] is not None:raise Rejected('Exact existing project root required')
    if t['mode']=='existing_project' and ('register' not in e['actions'] or not t['project_id']):raise Rejected('Exact observed project required')
    return e


def source_ref(e):return {'submission_id':e['submission_id'],'envelope_sha256':digest(e),'source_sha256':digest(e['source']),'origin_sha256':digest(e['origin'])}

def verify_source(domain, e, ref):
    return _verify_source(domain.admission, e, ref)


def _verify_source(permit, e, ref):
    from .admission import document_marker
    if ref.get('issue_id') != permit.deployment.binding('coordination_issue'):
        raise Rejected('Foreign source issue')
    content = permit._comment(ref, permit.deployment.binding('human'), 'member')
    if document_marker(content, SOURCE) != {'action': 'submit', 'binding': source_ref(e)}:
        raise Rejected('Genuine configured member source decision required')
    return content


def verify_resume_admission(permit, root, e, ref):
    chat = Conversation(root)
    expected_domain = {key: permit.config[key] for key in ('domain_id', 'generation')}
    _validate_envelope(chat, e, permit, expected_domain, current=False)
    _verify_source(permit, e, ref)
    return digest([str(chat.root), e, ref])


def rows(domain,kind,key):
    values=domain.store.db.execute('SELECT data FROM events WHERE kind=? AND key=? ORDER BY seq LIMIT 10001',(kind,key)).fetchall()
    if len(values)>10000:raise Rejected('Scoped event history exceeds bounded read; preserve and reconcile')
    return [strict_json(r['data'].encode()) for r in values]


def load_bound(domain,sid):
    values=rows(domain,'CHAT_SUBMISSION_BOUND',sid)
    if not values or any(v!=values[0] for v in values):raise Rejected('Missing or conflicting submission binding')
    e=strict_json(domain.store.read_blob(values[0]['envelope_sha256']));c=Conversation(values[0]['root'])
    validate_envelope(c,e,domain,current=False);verify_source(domain,e,values[0]['source_decision'])
    return c,e,values[0]


def check_head(c,e):
    view=c.plans.view(c.plans.events(e['plan']['plan_id']))
    if view['revision']!=e['plan']['revision']:raise ScopeChanged('Plan revision differs from the exact submitted scope')
    if c.documents(e['plan']['plan_id'])!=e['plan']:raise Rejected('Submission superseded by a plan edit')
    if c.tree.path(c.base(e['submission_id'])+'/cancel.json').exists():raise Rejected('Submission cancellation requested; reconcile started work only')


def effect_link(domain,key):
    # A request and a registration operation have independent links; never a project-wide hold.
    values=rows(domain,'CHAT_EFFECT_SCOPE',key.rsplit(':',1)[0])
    if not values:return None
    if any(v!=values[0] for v in values):raise Rejected('Ambiguous effect scope')
    return values[0]


def active_guard(domain):
    domain.require_writer()
    if domain.stopping:raise Rejected('Shutdown: no new chat effect or source read')
    control=getattr(domain,'control_effect_guard',None)
    if control:control()


def check_effect(domain,key):
    if key is None:return  # preexisting non-effect ownership checks remain useful
    link=effect_link(domain,key)
    if not link:return
    active_guard(domain)
    c,e,_=load_bound(domain,link['submission_id']);check_head(c,e)
    if rows(domain,'CHAT_CANCEL_REQUESTED',e['submission_id']):raise Rejected('Cancelled submission cannot dispatch')
    if e['schema']==2:
        from .relay import guard
        guard(domain,e)
    kind=key.rsplit(':',1)[1]
    action='execute' if kind=='execute' else ('promote' if kind in ('project','resource','scaffold') else 'publish')
    if action not in e['actions']:raise Rejected('Effect outside source scope')


def not_dispatched(domain,key):
    """Positive evidence for the latest reservation, never absence/readback."""
    starts=rows(domain,'CHAT_EFFECT_START',key)
    evidence=rows(domain,'CHAT_EFFECT_NOT_DISPATCHED',key)
    if not starts or not evidence:return False
    last=starts[-1]
    if not last.get('relay_fence'):return False
    proof=evidence[-1]
    return (proof.get('error_type')=='HealthFailure' and proof.get('error_code')=='CHECK_TIMEOUT'
            and proof.get('boundary')=='PROVIDER_BEFORE_CONSUMPTION' and proof.get('transport_possible') is False
            and proof['reservation_sha256']==digest(last)
            and not any(v['reservation_sha256']==digest(last) for v in rows(domain,'CHAT_EFFECT_CONSUMED',key)))

def record_nondispatch(domain,key,error):
    from .health import CURRENT,HealthFailure
    # Only a positively observed local deadline cut is eligible for a fresh
    # reservation. A stale fence, cancellation or changed authority remains
    # reconciliation-only even when this invocation did not consume its claim.
    if not isinstance(error,HealthFailure) or error.code!='CHECK_TIMEOUT':return
    claim=_claim.get()
    if (claim is None or claim.domain is not domain or claim.key!=key or not claim.active or claim.used
            or claim.owner!=(os.getpid(),threading.get_ident())):return
    if 'relay_fence' not in claim.record:return
    domain.require_writer()
    if rows(domain,'CHAT_EFFECT_START',key)[-1:]!=[claim.record]:return
    budget=CURRENT.get()
    value={'reservation_sha256':digest(claim.record),'boundary':'PROVIDER_BEFORE_CONSUMPTION',
           'transport_possible':False,'error_type':type(error).__name__,
           'error_code':error.code,'remaining_budget_ms':None if budget is None else max(0,int((budget.deadline-time.monotonic())*1000))}
    with domain.store.db:domain.store.event('CHAT_EFFECT_NOT_DISPATCHED',key,value)

def failure_snapshot(domain,error=None):
    """First-failure facts from the owned journal; never a dispatch permission."""
    domain.require_writer()
    from .health import CURRENT
    budget=CURRENT.get();effects=[]
    for item in domain.store.db.execute('SELECT key FROM effects ORDER BY key LIMIT 100'):
        key=item['key'];starts=rows(domain,'CHAT_EFFECT_START',key)
        if not starts:continue
        e=domain.store.effect(key)
        effects.append({'key':key,'disposition':e['disposition'],'response_present':e['response'] is not None,
            'response_sha256':None if e['response'] is None else digest(e['response']),
            'reservation_sha256':digest(starts[-1]),'consumed':bool(rows(domain,'CHAT_EFFECT_CONSUMED',key)),
            'positive_nondispatch':not_dispatched(domain,key)})
    scope=domain.admission.config.get('relay',{}).get('admission',{}).get('scope_id')
    approved=rows(domain,'RELAY_SCOPE',scope) if scope else []
    return {'error_type':None if error is None else type(error).__name__,'error_code':None if error is None else getattr(error,'code',None),
            'requests':[{'id':x['id'],'phase':x['phase']} for x in domain.store.db.execute('SELECT id,phase FROM requests ORDER BY id LIMIT 100')],
            'effects':effects,'preparing':[{'key':x['key'],'sha256':sha(x['data'].encode())} for x in domain.store.db.execute("SELECT key,data FROM events WHERE kind='PREPARING' ORDER BY seq LIMIT 100")],
            'authority_expires_at':approved[-1]['expires_at'] if approved else None,
            'remaining_budget_ms':None if budget is None else max(0,int((budget.deadline-time.monotonic())*1000))}

@contextmanager
def effect_start(domain,key):
    """Reserve exactly one possible call under the same lock as plan edit/cancel.

    SQLite CHAT_EFFECT_START commit is the linearization point. The in-process
    claim only permits this invocation; a durable start alone never permits replay.
    """
    link=effect_link(domain,key)
    if link is None:
        yield;return
    active_guard(domain)
    c,e,_=load_bound(domain,link['submission_id'])
    with c.tree.lock(LOCK):
        check_effect(domain,key)
        starts=rows(domain,'CHAT_EFFECT_START',key)
        if starts and not (e['schema']==2 and not_dispatched(domain,key)):raise Rejected('Possible prior effect: readback only')
        effect=domain.store.effect(key)
        if effect is None or effect['response'] is not None or effect['disposition']!='OUTCOME_UNKNOWN':raise Rejected('Fresh durable effect intent required')
        record={'submission_id':e['submission_id'],'envelope_sha256':digest(e),'effect_key':key,'target_sha256':digest(effect['target'])}
        if e['schema']==2:
            from .relay import guard
            if starts:record['reservation_attempt']=len(starts)+1
            record['relay_fence']=guard(domain,e)
        with domain.store.db:domain.store.event('CHAT_EFFECT_START',key,record)
    claim=InvocationClaim(domain,key,record);token=_claim.set(claim)
    try:yield
    finally:
        claim.revoke();_claim.reset(token)


def provider_scope(domain,key,args):
    if not isinstance(key,str) or ':' not in key:raise Rejected('Mutation requires exact effect scope')
    identity,kind=key.rsplit(':',1);canonical_uuid(identity)
    effect=domain.store.effect(key)
    if effect is None or effect['response'] is not None or effect['disposition']!='OUTCOME_UNKNOWN':raise Rejected('Fresh possible-effect intent required')
    if kind in ('project','resource'):
        row=domain.store.project(identity)
        if effect['target'].get('project_key')!=row['key']:raise Rejected('Registration scope differs')
    elif kind in ('create','assign','execute'):
        row=domain.store.request(identity)
        if effect['target'].get('request_id')!=row['id']:raise Rejected('Request scope differs')
    else:raise Rejected('Unsupported remote effect kind')
    # Scope is checked against the actual transport operands, not merely a
    # caller-supplied existing effect key.
    if kind=='create':
        project=domain.store.project(row['data']['project_key'])
        from .domain import OwnedTree
        expected=['issue','create','--project',project['project_id'],'--status','backlog','--title',row['data']['title'],'--description-file']
        if args[:-1]!=expected:raise Rejected('Create transport is outside effect scope')
        raw=read_file(Path(args[-1]))
        if sha(raw)!=row['data']['description_sha256']:raise Rejected('Create payload differs from reserved effect')
    elif kind=='assign':
        if args!=['issue','assign',row['issue_id'],'--to-id',domain.deployment.binding('squad'),'--no-start']:raise Rejected('Assignment transport differs')
    elif kind=='execute':
        if args!=['issue','status',row['issue_id'],'todo']:raise Rejected('Execution transport differs')
    elif kind=='project':
        if args!=['project','create','--title',row['data']['remote_title'],'--description',row['data']['remote_description']]:raise Rejected('Project transport differs')
    elif kind=='resource':
        expected=['project','resource','add',row['project_id'],'--type','local_directory','--local-path',row['data']['root'],'--daemon-id',domain.deployment.binding('daemon'),'--execution-mode','in_place']
        if args!=expected:raise Rejected('Resource transport differs')
    link=effect_link(domain,key)
    if link is None:return nullcontext()
    claim=_claim.get()
    if claim is not None and claim.domain is domain and claim.key==key:
        if rows(domain,'CHAT_EFFECT_START',key)[-1:]!=[claim.record]:raise Rejected('Effect reservation changed')
        # Last scoped provider gate, immediately before transport.call. Consumption
        # is irreversible even when transport fails or loses its response.
        if 'relay_fence' in claim.record:
            from .relay import guard
            _, envelope, _ = load_bound(domain,link['submission_id'])
            guard(domain,envelope,token=claim.record['relay_fence'])
        claim.consume()
        if 'relay_fence' in claim.record:
            with domain.store.db:domain.store.event('CHAT_EFFECT_CONSUMED',key,{'reservation_sha256':digest(claim.record),'transport_possible':True})
        return nullcontext()
    raise Rejected('Chat mutation requires the current reservation invocation; readback only after interruption')


def bind_operation(domain,operation):
    from .native import check_operation_identity
    domain.require_writer()
    command=check_operation_identity(domain,operation)
    from .desktop_decisions import operation_tree
    from .admission import document_marker
    b=operation['chat_binding'];fields(b,{'submission_id','envelope_sha256','source_decision','step','plan_head_sha256'})
    sid=canonical_uuid(b['submission_id']);tree,base=operation_tree(domain)
    record=strict_json(tree.read(base+'chat/'+sid+'/source.json'));fields(record,{'root','envelope'})
    c=Conversation(record['root']);e=validate_envelope(c,record['envelope'],domain,current=False)
    if e['submission_id']!=sid or digest(e)!=b['envelope_sha256'] or digest(e['plan'])!=b['plan_head_sha256'] or b['step']!=operation['operation']:raise Rejected('Operation source binding differs')
    verify_source(domain,e,b['source_decision'])
    if e['schema']==2 and operation['operation'] not in ('capture','chat-control'):
        from .relay import guard
        guard(domain,e)
    verb=operation['operation'];rid=e['request_id']
    if verb=='register-project':
        r=operation['registration'];expected='promote' if r['mode']=='new_idea' else 'register'
        if expected not in e['actions'] or r['root']!=e['target']['root'] or r['mode']!=e['target']['mode']:raise Rejected('Project derivation outside submission')
        if expected=='promote' and (r['project_key']!=rid or r['idea_root']!=str(c.root) or r['materials']['initial_spec_relative_path']!=e['plan']['spec_sha256']):raise Rejected('Promotion content/revision differs')
        if expected=='register' and r['project_id']!=e['target']['project_id']:raise Rejected('Chosen existing project differs')
        scope=r['project_key']
    elif verb=='chat-control':
        scope=None;expected=operation['action']
        if type(operation['expected_control_seq'])is not int or operation['expected_control_seq']<0:raise Rejected('Exact nonnegative control sequence required')
        if expected not in ('cancel','resume'):raise Rejected('Unsupported scoped control')
    else:
        if verb not in ('publish','bind-execution','execute','capture') or operation['request_id']!=rid:raise Rejected('Request not derived from submission')
        expected='execute' if verb in ('bind-execution','execute') else 'publish'
        if expected not in e['actions']:raise Rejected('Action outside source command')
        scope=rid
        if verb=='publish':
            p=domain.store.project(operation['project_key'])
            if p['data']['root']!=e['target']['root'] or (e['target']['project_id'] is not None and p['project_id']!=e['target']['project_id']):raise Rejected('Project does not belong to submission')
            from .domain import OwnedTree
            preview=strict_json(OwnedTree(Path(p['data']['root'])).read('.ai/drafts/'+rid+'/planning-preview.json'))
            if preview['spec_sha256']!=e['plan']['spec_sha256']:raise Rejected('Published spec differs from approved revision')
    if 'decision' in operation:
        if operation['decision'].get('issue_id')!=domain.deployment.binding('coordination_issue'):raise Rejected('Foreign action decision issue')
        content=domain.admission._comment(operation['decision'],domain.deployment.binding('human'),'member')
        marker=document_marker(content,SOURCE)
        if verb=='chat-control':
            fields(marker,{'action','binding'});fields(marker['binding'],{'submission','control','source_sha256'})
            h=hash_value(marker['binding']['source_sha256']);control_source=c.read(c.base(sid)+'/control-sources/'+h+'.json')
            source_check(control_source,e['origin'],'aios-'+operation['action'])
            if digest(control_source)!=h or marker!={'action':operation['action'],'binding':{'submission':source_ref(e),'control':operation['expected_control_seq'],'source_sha256':h}}:raise Rejected('Exact new scoped control decision required')
        elif marker!=source_ref(e):raise Rejected('Separate action decision is not source-bound')
    existing=rows(domain,'CHAT_SUBMISSION_BOUND',sid)
    bound={'root':str(c.root),'envelope_sha256':digest(e),'source_decision':b['source_decision']}
    if existing and existing!=[bound]:raise Rejected('Existing submission cannot be rebound')
    # Capture/reconciliation may read an old revision. A fresh operation must hold
    # its head before admitting any new request or project.
    prior=rows(domain,'NATIVE_COMMAND',operation['operation_id'])
    if not prior and verb not in ('capture','chat-control'):
        with c.tree.lock(LOCK):check_head(c,e)
    # Reserve the exact input before the first binding write. A crash before
    # NATIVE_COMMAND cannot free this operation ID for different control input.
    if not rows(domain,'CHAT_OPERATION_INPUT',operation['operation_id']):
        with domain.store.db:domain.store.event('CHAT_OPERATION_INPUT',operation['operation_id'],command)
    if not existing:
        domain.store.blob(encode(e))
        with domain.store.db:domain.store.event('CHAT_SUBMISSION_BOUND',sid,bound)
    if scope:
        link={'submission_id':sid};old=rows(domain,'CHAT_EFFECT_SCOPE',scope)
        if old and old!=[link]:raise Rejected('Request/registration already belongs to another submission')
        if not old:
            with domain.store.db:domain.store.event('CHAT_EFFECT_SCOPE',scope,link)
    if verb=='chat-control':
        with c.tree.lock(LOCK):
            history=rows(domain,'CHAT_CONTROL',sid);existing=[v for v in history if v['operation_id']==operation['operation_id']]
            value={'operation_id':operation['operation_id'],'decision':operation['decision'],'envelope_sha256':digest(e),'sequence':operation['expected_control_seq']+1,'state':'CANCELLED' if operation['action']=='cancel' else 'RESUMED_CHECKPOINT','remote_stop':'NOT_REQUESTED_OR_PROVEN'}
            if existing:
                if existing!=[value]:raise Rejected('Conflicting control replay')
            else:
                if operation['expected_control_seq']!=len(history):raise Rejected('Stale control sequence')
                if rows(domain,'CHAT_CANCEL_REQUESTED',sid):raise Rejected('Terminal cancellation cannot resume')
                if operation['action']=='resume':check_head(c,e)
                with domain.store.db:
                    domain.store.event('CHAT_CONTROL',sid,value)
                    domain.store.event('CHAT_CANCEL_REQUESTED' if operation['action']=='cancel' else 'CHAT_RESUMED',sid,value)
        return {'submission_id':sid,**value}
    return None


def bound_operation(e,ref,op):
    op={k:v for k,v in op.items() if k!='operation_id'}
    op.update(schema_version=2,chat_binding={'submission_id':e['submission_id'],'envelope_sha256':digest(e),'source_decision':ref,'step':op['operation'],'plan_head_sha256':digest(e['plan'])})
    op['operation_id']=uid(e['submission_id'],op)
    return op


def validate_resume_prefix(domain, envelope, source_decision, previous, expected_count, *, cancel_key=None):
    """Validate each prior control against its paired resume and original command binding."""
    if len(previous) != expected_count or encode(previous) != encode(rows(domain, 'CHAT_RESUMED', envelope['submission_id'])):
        raise Rejected('Prior control sequence lacks its paired resume records')
    seen = set() if cancel_key is None else {cancel_key}
    for index, record in enumerate(previous, 1):
        fields(record, {'operation_id', 'decision', 'envelope_sha256', 'sequence', 'state', 'remote_stop'})
        prior_key = canonical_uuid(record['operation_id'])
        prior = bound_operation(envelope, source_decision, {'operation': 'chat-control', 'action': 'resume',
                                'expected_control_seq': index - 1, 'decision': record['decision']})
        prior_input = {'input_sha256': digest(prior), 'operation': 'chat-control'}
        if (prior_key in seen or type(record['sequence']) is not int or record['sequence'] != index
                or prior['operation_id'] != prior_key
                or rows(domain, 'CHAT_OPERATION_INPUT', prior_key) != [prior_input]
                or rows(domain, 'NATIVE_COMMAND', prior_key) != [prior_input]
                or record['state'] != 'RESUMED_CHECKPOINT' or record['envelope_sha256'] != digest(envelope)
                or record['remote_stop'] != 'NOT_REQUESTED_OR_PROVEN'):
            raise Rejected('Prior control decisions conflict with terminal cancellation')
        seen.add(prior_key)


def extend_operation(domain,e,ref,op):
    from .desktop_workflow import save_operation
    return save_operation(domain,bound_operation(e,ref,op))


class Coordinator:
    """Bounded serial foreground preparation; closes each read view before submit.

    Tests inject isolated runtime/transport consumers. The CLI has no injection or
    task bypass. No loop waits for engineering while holding a domain/controller.
    """
    def __init__(self,config,root,*,open_runtime=None,submit=None,client=None,test=False):
        from .scope import task_context
        if task_context() and not test:raise Rejected('Task context cannot submit chat decisions')
        if test and (open_runtime is None or client is None):raise Rejected('Explicit isolated dependencies required')
        from .lifecycle import open_runtime as opened
        from .native import run_command
        self.config=Path(config);self.c=Conversation(root);self.opened=open_runtime or opened;self.send=submit or run_command;self.client=client;self.test=test
    @contextmanager
    def runtime(self, *, resume_source=None):
        options = {'resume_source': resume_source} if resume_source is not None else {}
        domain,runner=self.opened(self.config,create=False,read_only=True,**options)
        try:
            if self.test and not domain.admission.test:raise Rejected('Test dependencies on real domain forbidden')
            if resume_source is not None and getattr(domain, 'verified_resume_sha256', None) != digest(resume_source):
                raise Rejected('Fresh read view lacks the verified source receipt')
            yield domain,runner.workflow
        finally:domain.close()
    def decision(self,d,e,action,binding):
        from .desktop_decisions import confirm
        if e.get('schema')==2:
            return self.cloud_decision(d,e,action,binding)
        with self.c.tree.lock(LOCK):
            check_head(self.c,e)
            if rows(d,'CHAT_CANCEL_REQUESTED',e['submission_id']):raise Rejected('Terminal cancellation cannot author another decision')
            return confirm(d,action,binding,digest({'action':action,'binding':binding}),client=self.client,chat_source=source_ref(e) if action not in ('submit','cancel') else None)
    def cloud_decision(self,d,e,action,binding):
        from .desktop_decisions import confirm
        def guard():
            with self.c.tree.lock(LOCK):
                check_head(self.c,e)
                if rows(d,'CHAT_CANCEL_REQUESTED',e['submission_id']):raise Rejected('Terminal cancellation cannot author another decision')
                from .relay import guard as relay_guard
                relay_guard(d,e)
        guard()
        # No plan lock or SQLite transaction spans member network waits. The
        # durable member intent remains readback-only if the final guard rejects.
        return confirm(d,action,binding,digest({'action':action,'binding':binding}),client=self.client,chat_source=source_ref(e) if action not in ('submit','cancel') else None,before_post=guard)
    def submit(self,e):
        # The caller may internally execute summary during this same invocation;
        # no planning approval event or separate GUI action is required.
        c=self.c;sid=canonical_uuid(e['submission_id'])
        origin_check(e['origin'],c.root)  # before member decisions or runtime acquisition
        with self.runtime() as (d,w):
            validate_envelope(c,e,d)
            with c.tree.lock(LOCK):
                c.write(c.base(sid)+'/envelope.json',e)
            source=self.decision(d,e,'submit',source_ref(e))
            c.journal(sid,'SOURCE_DECISION',source)
            if source['disposition']!='CONFIRMED':return source
            from .desktop_decisions import operation_tree
            tree,base=operation_tree(d);tree.write(base+'chat/'+sid+'/source.json',encode({'root':str(c.root),'envelope':e}))
            c.write(c.base(sid)+'/source-decision.json',source['decision'])
        c.journal(sid,'SUBMISSION_ACCEPTED',{'envelope_sha256':digest(e),'qualification':'CONFIGURED_MEMBER_ACTIVE_TURN_ATTESTATION_NOT_HOST_SIGNED'})
        return self.continue_or_block(e,source['decision'])
    def operation(self,d,e,ref,op):
        saved=extend_operation(d,e,ref,op);self.c.write(self.c.base(e['submission_id'])+'/operations/'+op['operation']+'.json',saved)
        return saved
    def execute(self,e,saved):
        self.current_operation=saved
        with self.runtime() as (d,w):
            validate_envelope(self.c,e,d,current=False)
            receipt = self.committed_result(d, saved)
        if receipt is not None:
            self.c.project_preparation(e['submission_id'], [receipt])
            value, _ = receipt
            return value['result']
        return self.send_operation(e, saved)

    @staticmethod
    def committed_result(domain, saved, *, allow_reconstruction=True):
        operation = saved['operation']
        key, verb = operation['operation_id'], operation['operation']
        commands = rows(domain, 'NATIVE_COMMAND', key)
        results = rows(domain, 'NATIVE_RESULT', key)
        expected = {'input_sha256': saved['input_sha256'], 'operation': verb}
        if commands and commands != [expected]:
            raise Rejected('Saved command binding differs')
        if results and not commands:
            raise Rejected('Result without original command')
        if not results or verb in ('execute', 'capture'):
            return None
        for reference in results:
            fields(reference, {'sha256'})
        result_sha = results[0]['sha256']
        if any(ref['sha256'] != result_sha for ref in results):
            raise Rejected('A preparation command has conflicting committed results')
        raw = domain.store.read_blob(result_sha)
        result = strict_json(raw)
        if (not isinstance(result, dict) or result.get('operation_id') != key or result.get('operation') != verb
                or raw != encode(result) or sha(raw) != result_sha):
            raise Rejected('Committed preparation result differs')

        # The SQLite result precedes unresolved-effect checks, service restoration
        # and the final lifecycle receipt. Only that complete tail can advance chat.
        prefix = 'submissions/' + key + '/'
        tree = domain.tree
        try:
            intent = strict_json(tree.read(prefix + 'intent.json'))
            operation_raw = tree.read(prefix + 'operation-result.json')
            observation = tree.read(prefix + 'observations/' + result_sha + '.json')
            receipt = strict_json(tree.read(prefix + 'result.json'))
        except FileNotFoundError as error:
            raise Rejected('Native preparation committed with an incomplete lifecycle submission') from error
        fields(intent, {'operation_id', 'config_sha256', 'input_sha256', 'was_running'}, {'recovery_origin'})
        recovery_origin = None
        claimed = [hash_value(record[field]) for record, field in
                   ((intent, 'recovery_origin'), (receipt, 'reconstruction_origin')) if field in record]
        if claimed:
            if not allow_reconstruction:
                raise Rejected('Recovered cancellation requires original lifecycle reconciliation')
            from .maintenance_recovery import reject_ordinary
            recovery_origin = reject_ordinary(tree, submission_key=key)
            if any(origin != recovery_origin for origin in claimed):
                raise Rejected('Submission does not bind the verified terminal recovery proof')
        receipt_binding(receipt, recovery_origin)
        if (intent['operation_id'] != key or intent['config_sha256'] != domain.admission.sha
                or intent['input_sha256'] != saved['input_sha256'] or type(intent['was_running']) is not bool
                or operation_raw != raw or observation != raw or receipt['operation_id'] != key
                or receipt['operation_result_sha256'] != result_sha or encode(receipt['result']) != raw
                or receipt['resumed'] is not intent['was_running'] or type(receipt['revision']) is not int
                or receipt['revision'] != domain.admission.config['revision']):
            raise Rejected('Completed lifecycle submission differs from its command, result or restoration intent')
        return receipt, recovery_origin

    def send_operation(self, e, saved):
        value=self.send(self.config,saved['operation']['operation'],saved['input_relative'],submit_mode=True,expected_input_sha256=saved['input_sha256'],expected_config_sha256=e['admission_sha256'],expected_project_root=e['target']['root'])
        kind = 'CURRENT_NATIVE_READBACK' if value.get('kind') == 'CURRENT_NATIVE_READBACK' else 'NATIVE_RESULT'
        self.c.journal(e['submission_id'],kind,value);return value.get('result',value)

    def recorded_steps(self, domain, e, source_decision, steps, index):
        """Read adjacent local preparation records in the current admitted read-only view."""
        from .desktop_decisions import operation_tree
        from .native import validate_operation

        receipts = []
        outstanding = None
        tree, prefix = operation_tree(domain)
        while index < len(steps):
            verb = steps[index]
            self.current_step, self.current_operation = verb, None
            relative = self.c.base(e['submission_id']) + '/operations/' + verb + '.json'
            if not self.c.tree.path(relative).exists():
                break
            domain.check(e['domain'])
            validate_envelope(self.c, e, domain)
            check_head(self.c, e)
            saved = self.c.read(relative)
            fields(saved, {'operation', 'input_path', 'input_relative', 'input_sha256'})
            op = saved['operation']
            if not isinstance(op, dict) or not isinstance(op.get('operation'), str):
                raise Rejected('Saved operation requires a named command')
            validate_operation(op)
            expected_binding = {'submission_id': e['submission_id'], 'envelope_sha256': digest(e),
                                'source_decision': source_decision, 'step': verb,
                                'plan_head_sha256': digest(e['plan'])}
            if op['operation'] != verb or op.get('chat_binding') != expected_binding:
                raise Rejected('Saved operation belongs to a different submission or step')
            operation_id = uid(e['submission_id'], {k: v for k, v in op.items() if k != 'operation_id'})
            input_name = prefix + operation_id + '.json'
            if (op['operation_id'] != operation_id or saved['input_relative'] != input_name
                    or saved['input_path'] != str(tree.path(input_name))):
                raise Rejected('Saved operation file identity differs')
            raw = tree.read(input_name)
            if raw != encode(op) or sha(raw) != saved['input_sha256']:
                raise Rejected('Saved operation input changed')
            self.current_operation = saved
            receipt = self.committed_result(domain, saved)
            if receipt is None:
                outstanding = saved
                break
            receipts.append(receipt)
            index += 1
        return index, outstanding, receipts
    def prepare_step(self,e,ref,verb):
        from . import desktop_workflow as D
        from .local import save_draft
        c=self.c;rid=e['request_id'];root=Path(e['target']['root'])
        with self.runtime() as (d,w):
            validate_envelope(c,e,d);check_head(c,e)
            saved_path=c.base(e['submission_id'])+'/operations/'+verb+'.json'
            if c.tree.path(saved_path).exists():return c.read(saved_path)
            if verb=='register-project':
                t=e['target'];kwargs={'project_id':t['project_id']} if t['mode']=='existing_project' else {'plan_id':e['plan']['plan_id'],'revision':e['plan']['revision'],'spec_sha256':e['plan']['spec_sha256'],'folder':t['folder'],'chat_request_id':rid}
                v=D.registration(d,w,c.root,**kwargs);action=v['action'];binding=v['binding']
                result=self.decision(d,e,action,binding)
                if result['disposition']!='CONFIRMED':return result
                op={'operation':verb,'registration':binding,'decision':result['decision']}
            else:
                p=D.project(d,root)
                if e['target']['project_id'] is not None and p['project_id']!=e['target']['project_id']:raise Rejected('Project identity changed')
                if verb=='publish':
                    events=c.plans.events(e['plan']['plan_id']);discussion=next(v['discussion'] for v in events if v['kind'] in ('plan','change') and v['revision']==e['plan']['revision'])
                    save_draft(root,discussion,request_id=rid)
                v=D.prepare(d,w,root,rid,verb)
                if verb in ('publish','bind-execution'):
                    action='execute' if verb=='bind-execution' else verb;result=self.decision(d,e,action,v['binding'])
                    if result['disposition']!='CONFIRMED':return result
                    v=D.prepare(d,w,root,rid,verb,result['decision']['sha256'])
                op=v['operation']
            return self.operation(d,e,ref,op)
    @staticmethod
    def preparation_steps(e):
        steps = [] if e['target']['mode'] == 'registered' else ['register-project']
        steps.append('publish')
        if 'execute' in e['actions']:
            steps.extend(('bind-execution', 'execute', 'capture'))
        return steps

    def advance(self, e, ref):
        return self._advance(e, ref, None)

    def _advance(self, e, ref, first_read):
        c = self.c
        sid = e['submission_id']
        self.current_step = 'read scoped cancellation'
        if c.tree.path(c.base(sid) + '/cancel.json').exists():
            return self.inspect_cancel(e)
        steps = self.preparation_steps(e)
        index = 0
        result = None
        while index < len(steps):
            verb = steps[index]
            path = c.base(sid) + '/operations/' + verb + '.json'
            saved = None
            if first_read is not None or c.tree.path(path).exists():
                if first_read is None:
                    with self.runtime() as (domain, _):
                        first_read = self.recorded_steps(domain, e, ref, steps, index)
                index, saved, receipts = first_read
                first_read = None
                c.project_preparation(sid, receipts)
                if index == len(steps):
                    break
                verb = steps[index]
            self.current_step, self.current_operation = verb, saved
            if saved is None:
                saved = self.prepare_step(e, ref, verb)
                if 'operation' not in saved:
                    return saved
                result = self.execute(e, saved)
            else:
                result = self.send_operation(e, saved)
            if verb=='execute' and not result.get('execution_confirmed'):
                return c.make_return(e,'OUTCOME_UNKNOWN','Engineering release is not yet confirmed. Preserve the original operation and reconcile its actual runs.\n',{'last_commit':verb,'result':result,'resume_command':self.resume_command(sid)})
            index += 1
        if 'execute' not in e['actions']:return self.supervise(e,publication_only=True)
        # A captured result is immutable history, not current completion authority.
        return self.supervise(e,captured=result)
    def advance_step(self,e,ref):
        """One reusable preparation/native unit; no loop waits for engineering."""
        c=self.c;sid=e['submission_id']
        if c.tree.path(c.base(sid)+'/cancel.json').exists():return self.inspect_cancel(e)
        steps=(['register-project'] if e['target']['mode']!='registered' else [])+['publish']+(['bind-execution','execute'] if 'execute' in e['actions'] else [])
        completed={x['data']['step'] for x in c.events(sid) if x['kind']=='STEP_COMPLETED'}
        for verb in steps:
            if verb in completed:continue
            self.current_step=verb;self.current_operation=None
            rel=c.base(sid)+'/operations/'+verb+'.json'
            if not c.tree.path(rel).exists():
                saved=self.prepare_step(e,ref,verb)
                return {'continuation':'PREPARED','step':verb} if 'operation' in saved else saved
            saved=self.prepare_step(e,ref,verb);result=self.execute(e,saved)
            if result.get('continuation')=='PENDING':
                if (verb!='publish' or set(result)!={'continuation','operation_id','operation','phase'}
                        or result['operation_id']!=saved['operation']['operation_id'] or result['operation']!=verb):
                    raise Rejected('Partial native continuation binding differs')
                return result
            if verb=='execute' and not result.get('execution_confirmed'):
                return c.make_return(e,'OUTCOME_UNKNOWN','Engineering release is not yet confirmed. Preserve the original operation and reconcile its actual runs.\n',{'last_commit':verb,'result':result,'resume_command':self.resume_command(sid)})
            c.journal(sid,'STEP_COMPLETED',{'step':verb,'operation_id':saved['operation']['operation_id']})
            return {'continuation':'COMMITTED','step':verb}
        if 'execute' not in e['actions']:return self.supervise(e,publication_only=True)
        self.current_step='capture';self.current_operation=None
        saved=self.prepare_step(e,ref,'capture');result=self.execute(e,saved)
        return self.supervise(e,captured=result)

    def resume_command(self,sid):
        import shlex
        return 'ai-engineering-os chat resume --config '+shlex.quote(str(self.config))+' --root '+shlex.quote(str(self.c.root))+' --submission-id '+sid+' --origin <exact-original-origin.json>'
    def resume(self,sid,origin,source=None):
        self.c.inspect(sid,origin);e=self.c.envelope(sid)
        ref=self.c.read(self.c.base(sid)+'/source-decision.json')
        first_read = None
        read_error = None
        with self.runtime(resume_source=[str(self.c.root), e, ref]) as (domain, _):
            validate_envelope(self.c, e, domain, current=False)
            if source is None and not self.c.tree.path(self.c.base(sid) + '/cancel.json').exists():
                # The snapshot was opened after the external source read.
                # Complete the local inspection before opening a native writer.
                try:
                    first_read = self.recorded_steps(domain, e, ref, self.preparation_steps(e), 0)
                except (Rejected, OSError, sqlite3.DatabaseError, HandoffConflictError) as error:
                    read_error = error
        if read_error is not None:
            return self.blocked_return(e, read_error)
        if source is not None:
            control=self.resume_control(e,source)
            if control.get('disposition')=='OUTCOME_UNKNOWN':return control
        if self.c.tree.path(self.c.base(sid)+'/cancel.json').exists():return self.inspect_cancel(e)
        try:
            return self._advance(e, ref, first_read)
        except (Rejected, OSError, sqlite3.DatabaseError, HandoffConflictError) as error:
            return self.blocked_return(e, error)

    def supervise(self,e,*,captured=None,publication_only=False):
        """One fresh scoped read after capture, no trigger, lock-held wait or ticker.

        Local watch cannot fetch a new native result. The active original frontend
        invokes resume after Direct is released; that reuses commands, captures,
        and reads this one issue's actual runs. A failed/missing terminal result is
        never inferred healthy from a heartbeat or old RUNNING projection.
        """
        from .health import budget
        self.current_step='supervise'
        with self.runtime() as (d,w), budget(category='CHAT_SUPERVISION'):
            validate_envelope(self.c,e,d,current=False)
            request_id = e['request_id']
            issue = w.provider.get_issue(request_id)
            observed=w.provider.runs(request_id)
            if w.provider.get_issue(request_id)!=issue:raise Rejected('Issue drift during scoped supervision')
            history=rows(d,'COMMITTED',request_id+':execute')
            confirmed={rid for value in history for rid in value.get('run_ids',[])}
            minimal=[{k:r.get(k) for k in ('id','status','agent_id','runtime_id')} for r in observed]
            active={'queued','dispatched','running','waiting_local_directory'};failed={'failed','cancelled','canceled','timed_out'};terminal={'completed'}|failed
            if any(r['status'] not in active|terminal for r in minimal):raise Rejected('Unknown native run status; preserve and reconcile')
            if publication_only:
                state='PUBLISHED_BACKLOG' if issue.status=='backlog' and not minimal and not confirmed else 'RECONCILIATION_REQUIRED'
                category='PUBLICATION_ONLY_NO_EXECUTION' if state=='PUBLISHED_BACKLOG' else 'PUBLICATION_STATE_CONFLICT'
            elif not confirmed or not confirmed.issubset({r['id'] for r in minimal}):
                state='RECONCILIATION_REQUIRED';category='CONFIRMED_RUN_UNAVAILABLE'
            elif issue.status not in ('todo','in_progress','in_review'):
                state='RECONCILIATION_REQUIRED';category='ISSUE_STATE_WITHOUT_ELIGIBLE_HANDOFF'
            elif any(r['status'] in active for r in minimal):
                # An authorized successor can be working despite an older failure.
                # Keep the full scoped inventory; do not re-release or erase history.
                state='RUNNING'
                working=[r for r in minimal if r['status'] in active]
                category='NATIVE_RUN_WAITING_LOCAL_DIRECTORY' if all(r['status']=='waiting_local_directory' for r in working) else 'NATIVE_RUN_ACTIVE'
            elif captured and captured.get('captured') and issue.status=='in_review':
                from dataclasses import asdict
                from .protocol.handoff import select_eligible_handoff
                # Revalidate even an unchanged historical publication. Missing,
                # foreign, changed or incomplete comments cannot attest readiness.
                inventory=w.provider.comments(request_id)
                selected=select_eligible_handoff(issue=issue,inventory=inventory,
                    reviewer_agent_ids=(d.deployment.binding('reviewer'),),
                    handoff_author_agent_ids=(d.deployment.binding('lead'),))
                if w.provider.get_issue(request_id)!=issue or w.provider.runs(request_id)!=observed:
                    raise Rejected('Native state drift during handoff eligibility')
                handoff=captured['handoff']
                eligible=(selected is not None and asdict(selected.publication_identity)==handoff['identity']
                    and sha(selected.content_utf8)==handoff['sha256']
                    and selected.review_author_id==handoff['review_author_id']
                    and selected.handoff_author_id==handoff['handoff_author_id']
                    and any(r['status']=='completed' for r in minimal))
                if eligible:
                    body=d.store.read_blob(handoff['sha256']).decode()
                    details={'result':captured,'resume_command':self.resume_command(e['submission_id'])}
                    return self.c.make_return(e,'READY_FOR_HUMAN_REVIEW',body,details)
                state='RECONCILIATION_REQUIRED';category='HISTORICAL_HANDOFF_NOT_CURRENTLY_ELIGIBLE'
            elif any(r['status'] in failed for r in minimal):
                state='REPAIR_REQUIRED';category='NATIVE_RUN_FAILED'
            else:
                state='REPAIR_REQUIRED';category='COMPLETED_WITHOUT_ELIGIBLE_HANDOFF'
        details={'category':category,'issue_id':issue.id,'issue_status':issue.status,'runs':minimal,'confirmed_run_ids':sorted(confirmed),'observation':'FRESH_SCOPED_NATIVE_READ','next_action':('Publication is complete; any execution needs separate explicit source authority and its own decision' if state=='PUBLISHED_BACKLOG' else 'Original coordinator must reconcile this exact execution and capture again after Direct release; no new release or wake is authorized'),'resume_command':self.resume_command(e['submission_id'])}
        self.c.journal(e['submission_id'],'NATIVE_OBSERVATION',details)
        body=('Published to Backlog; no engineering run or execution authority is present.' if state=='PUBLISHED_BACKLOG' else 'Engineering is waiting for the owned local directory; no eligible handoff yet.' if category=='NATIVE_RUN_WAITING_LOCAL_DIRECTORY' else 'Engineering has an observed active native run; historical failures remain recorded, no eligible handoff yet.' if state=='RUNNING' else 'The scoped native execution needs coordinator reconciliation: '+category+'.')+'\n'
        return self.c.make_return(e,state,body,details)

    def failure_context(self,e):
        """Scoped admitted state snapshot; no business-provider read or effect retry."""
        saved=getattr(self,'current_operation',None);op=saved.get('operation',{}) if saved else {}
        context={'operation_id':op.get('operation_id'),'operation':op.get('operation',getattr(self,'current_step','unknown')),'input_sha256':saved.get('input_sha256') if saved else None,'effects':[],'state_read':'UNAVAILABLE'}
        try:
            with self.runtime() as (d,w):
                validate_envelope(self.c,e,d,current=False)
                keys={e['request_id']}
                if op.get('registration'):keys.add(op['registration']['project_key'])
                for key in sorted(keys):
                    for kind in ('create','assign','execute','project','resource','scaffold'):
                        effect=d.store.effect(key+':'+kind)
                        if effect:context['effects'].append({'key':key+':'+kind,'disposition':effect['disposition'],'response_saved':effect['response'] is not None,'target_sha256':digest(effect['target'])})
                context['state_read']='AVAILABLE'
        except (Rejected,OSError,sqlite3.DatabaseError,HandoffConflictError) as error:
            context['state_error_type']=type(error).__name__
        return context

    def failure_return(self,e,error):
        from .workflow import UnknownOutcome,DispatchStopped
        from .health import HealthFailure
        sid=e['submission_id'];events=self.c.events(sid);context=self.failure_context(e)
        failure={'step':getattr(self,'current_step','source validation'),'error_type':type(error).__name__,'error':str(error),'context':context}
        failure_sha=digest(failure);self.c.write(self.c.base(sid)+'/diagnostics/'+failure_sha+'.json',failure)
        unresolved=[v['key'] for v in context['effects'] if v['disposition']!='COMMITTED']
        state='RECONCILIATION_REQUIRED';category='SCOPED_GUARD_REJECTED'
        action='Original coordinator reconciles the exact checkpoint and saved operation; no blind repost or new-ID retry'
        if unresolved or isinstance(error,UnknownOutcome):state='OUTCOME_UNKNOWN';category='POSSIBLE_EFFECT_UNRESOLVED'
        elif isinstance(error,ScopeChanged) and context['state_read']=='AVAILABLE':
            state='HUMAN_BLOCKER';category='NEW_SCOPE_AUTHORIZATION_REQUIRED'
            action='Original user must explicitly authorize the changed plan scope in a new submission; the old submission cannot expand or resume it'
        elif context['state_read']=='AVAILABLE' and (isinstance(error,TimeoutError) or isinstance(error,HealthFailure) and error.code=='CHECK_TIMEOUT'):
            state='RETRYABLE_ERROR';category='SCOPED_OBSERVATION_TIMEOUT'
            action='Original coordinator resumes the same operation after checking Direct/tool availability; this timeout is not human-only blockage'
        elif isinstance(error,(DispatchStopped,HealthFailure)):state='HELD';category='EXISTING_CONTROL_OR_HEALTH_HOLD'
        elif isinstance(error,(OSError,sqlite3.DatabaseError)):category='OWNED_STATE_UNAVAILABLE'
        last=next((x['kind'] for x in reversed(events) if x['kind'] not in ('RETURN_PENDING','NATIVE_OBSERVATION')),'SOURCE_CAPTURED')
        details={'category':category,'failed_step':getattr(self,'current_step','source validation'),'diagnostic_sha256':failure_sha,'context':context,'last_commit':last,'unresolved_effects':unresolved,'required_action':action,'actor':'original user' if state=='HUMAN_BLOCKER' else 'original genuine coordinator','resume_command':self.resume_command(sid)}
        if state=='HUMAN_BLOCKER':
            details={'failed_observation':'Observed plan revision differs; diagnostic SHA-256 '+failure_sha,'last_commit':last,'unresolved_attempt':'No unresolved effect observed; retained original source and operation','required_action':action,'actor':'original user','resume_command':self.resume_command(sid)}
            if e.get('schema')==2:details['blocker_kind']='decision'
        return self.c.make_return(e,state,category+'. '+action+'.\n',details)

    def continue_or_block(self, e, ref):
        try:
            return self.advance(e, ref)
        except (Rejected, OSError, sqlite3.DatabaseError, HandoffConflictError) as error:
            return self.blocked_return(e, error)

    def blocked_return(self, e, error):
        from .workflow import UnknownOutcome,DispatchStopped
        from .health import HealthFailure
        sid=e['submission_id'];events=self.c.events(sid);context=self.failure_context(e)
        failure={'step':getattr(self,'current_step','source validation'),'error_type':type(error).__name__,'error':str(error),'context':context}
        failure_sha=digest(failure);self.c.write(self.c.base(sid)+'/diagnostics/'+failure_sha+'.json',failure)
        unresolved=[v['key'] for v in context['effects'] if v['disposition']!='COMMITTED']
        state='RECONCILIATION_REQUIRED';category='SCOPED_GUARD_REJECTED'
        action='Original coordinator reconciles the exact checkpoint and saved operation; no blind repost or new-ID retry'
        if unresolved or isinstance(error,UnknownOutcome):state='OUTCOME_UNKNOWN';category='POSSIBLE_EFFECT_UNRESOLVED'
        elif isinstance(error,ScopeChanged) and context['state_read']=='AVAILABLE':
            state='HUMAN_BLOCKER';category='NEW_SCOPE_AUTHORIZATION_REQUIRED'
            action='Original user must explicitly authorize the changed plan scope in a new submission; the old submission cannot expand or resume it'
        elif context['state_read']=='AVAILABLE' and (isinstance(error,TimeoutError) or isinstance(error,HealthFailure) and error.code=='CHECK_TIMEOUT'):
            state='RETRYABLE_ERROR';category='SCOPED_OBSERVATION_TIMEOUT'
            action='Original coordinator resumes the same operation after checking Direct/tool availability; this timeout is not human-only blockage'
        elif isinstance(error,(DispatchStopped,HealthFailure)):state='HELD';category='EXISTING_CONTROL_OR_HEALTH_HOLD'
        elif isinstance(error,(OSError,sqlite3.DatabaseError)):category='OWNED_STATE_UNAVAILABLE'
        last=next((x['kind'] for x in reversed(events) if x['kind'] not in ('RETURN_PENDING','NATIVE_OBSERVATION')),'SOURCE_CAPTURED')
        details={'category':category,'failed_step':getattr(self,'current_step','source validation'),'diagnostic_sha256':failure_sha,'context':context,'last_commit':last,'unresolved_effects':unresolved,'required_action':action,'actor':'original user' if state=='HUMAN_BLOCKER' else 'original genuine coordinator','resume_command':self.resume_command(sid)}
        if state=='HUMAN_BLOCKER':
            details={'failed_observation':'Observed plan revision differs; diagnostic SHA-256 '+failure_sha,'last_commit':last,'unresolved_attempt':'No unresolved effect observed; retained original source and operation','required_action':action,'actor':'original user','resume_command':self.resume_command(sid)}
        return self.c.make_return(e,state,category+'. '+action+'.\n',details)
    def held_cancel_readback(self, domain, envelope, source_decision, control):
        """Read a committed withdrawal when a pending request effect holds lifecycle completion."""
        from .desktop_decisions import operation_tree
        from .fault_control import Journal as FaultJournal
        from .health import budget, poll
        from .native import validate_project_scope

        if not domain.read_only or control.get('action') != 'cancel':
            raise Rejected('Cancellation readback requires an admitted read-only view')
        sid = envelope['submission_id']
        request_id = envelope['request_id']
        unknown = []
        for kind in ('create', 'assign', 'execute'):
            key = request_id + ':' + kind
            effect = domain.store.effect(key)
            if effect is None or effect['disposition'] != 'OUTCOME_UNKNOWN':
                continue
            if (effect['kind'] != kind or not isinstance(effect['target'], dict)
                    or effect['target'].get('request_id') != request_id
                    or rows(domain, 'CHAT_EFFECT_SCOPE', request_id) != [{'submission_id': sid}]
                    or encode(rows(domain, 'INTENT', key)) != encode([{'kind': kind, 'target': effect['target']}])):
                raise Rejected('Unresolved effect does not match this submission')
            unknown.append({'key': key, 'disposition': 'OUTCOME_UNKNOWN'})
        if not unknown:
            return None

        operation = bound_operation(envelope, source_decision, control)
        key = operation['operation_id']
        prefix = 'submissions/' + key
        directory = domain.tree.path(prefix)
        committed = rows(domain, 'CHAT_CANCEL_REQUESTED', sid)
        history = rows(domain, 'CHAT_CONTROL', sid)
        if any(not isinstance(row, dict) for row in history):
            raise Rejected('Invalid cancellation history')
        started = directory.exists()
        if not started and (committed or any(row.get('operation_id') == key for row in history)
                or any(rows(domain, kind, key) for kind in ('NATIVE_COMMAND', 'CHAT_OPERATION_INPUT', 'NATIVE_RESULT'))):
            raise Rejected('Recorded cancellation lacks its lifecycle intent')
        names = {member.name for member in directory.iterdir()} if started else set()
        complete = names == {'intent.json', 'operation-result.json', 'observations', 'result.json'}
        if started and names != {'intent.json'} and not complete:
            raise Rejected('Incomplete cancellation lifecycle evidence requires reconciliation')
        domain.check(envelope['domain'])
        faults = FaultJournal(domain.tree)
        with budget(category='ORDINARY_PUBLICATION_ADMISSION'), faults.locked(existing=True) as value:
            # A recovery record needs its original reconciliation and cannot use this view.
            faults.check_dispatch(value, None)
            poll()
        raw = encode(operation)
        command = {'input_sha256': sha(raw), 'operation': 'chat-control'}
        itree, base = operation_tree(domain)
        relative = base + key + '.json'
        projection = self.c.base(sid) + '/operations/chat-control.json'
        expected_saved = {'operation': operation, 'input_path': str(itree.path(relative)),
                          'input_relative': relative, 'input_sha256': sha(raw)}
        binding = {'root': str(self.c.root), 'envelope_sha256': digest(envelope), 'source_decision': source_decision}
        if (encode(rows(domain, 'CHAT_SUBMISSION_BOUND', sid)) != encode([binding])
                or domain.store.read_blob(digest(envelope)) != encode(envelope)
                or itree.read(base + 'chat/' + sid + '/source.json') != encode({'root': str(self.c.root), 'envelope': envelope})):
            raise Rejected('Saved cancellation submission differs')
        validate_project_scope(domain, operation, envelope['target']['root'])
        sequence = control['expected_control_seq'] + 1
        terminal = {'operation_id': key, 'decision': control['decision'], 'envelope_sha256': digest(envelope),
                    'sequence': sequence, 'state': 'CANCELLED', 'remote_stop': 'NOT_REQUESTED_OR_PROVEN'}
        previous = history[:-1] if started else history
        validate_resume_prefix(domain, envelope, source_decision, previous, sequence - 1, cancel_key=key)
        if not started:
            if self.c.tree.path(projection).exists() and encode(self.c.read(projection)) != encode(expected_saved):
                raise Rejected('Saved cancellation projection differs')
            if itree.path(relative).exists() and itree.read(relative) != raw:
                raise Rejected('Saved cancellation input differs')
            return None  # All prior controls match the source decision and no native tail exists.
        saved = self.c.read(projection)
        if (encode(saved) != encode(expected_saved) or itree.read(relative) != raw
                or domain.store.read_blob(sha(raw)) != raw):
            raise Rejected('Saved cancellation differs from its authenticated operation')
        intent = strict_json(domain.tree.read(prefix + '/intent.json'))
        fields(intent, {'operation_id', 'input_sha256', 'config_sha256', 'was_running'})
        if (intent['operation_id'] != key or intent['input_sha256'] != sha(raw)
                or intent['config_sha256'] != domain.admission.sha or type(intent['was_running']) is not bool):
            raise Rejected('Cancellation lifecycle intent differs')
        if (encode(history[-1:]) != encode([terminal]) or encode(committed) != encode([terminal])
                or rows(domain, 'CHAT_OPERATION_INPUT', key) != [command]
                or rows(domain, 'NATIVE_COMMAND', key) != [command]):
            raise Rejected('Terminal cancellation lacks its bound command and paired control records')
        result = {'operation': 'chat-control', 'mode': domain.mode, **domain.admission.applicability,
                  'submission_id': sid, **terminal}
        result_sha = digest(result)
        if (rows(domain, 'NATIVE_RESULT', key) != [{'sha256': result_sha}]
                or domain.store.read_blob(result_sha) != encode(result)):
            raise Rejected('Committed cancellation result differs')
        if complete:
            observations = domain.tree.path(prefix + '/observations')
            if {p.name for p in observations.iterdir()} != {result_sha + '.json'}:
                raise Rejected('Unexpected cancellation lifecycle observations')
            if self.committed_result(domain, saved, allow_reconstruction=False) is None:
                raise Rejected('Completed cancellation lacks a verified lifecycle receipt')
        domain.check(envelope['domain'])
        return {**result, 'lifecycle': 'RECEIPT_VERIFIED' if complete else 'HELD_FOR_RECONCILIATION',
                'service_restoration': 'UNCONFIRMED',
                'observation': 'ADMITTED_READ_ONLY_SNAPSHOT',
                'unresolved_effects': unknown}

    def inspect_cancel(self,e,*,capture_late=True):
        # Withdrawal is durable independently of its native control projection.
        # Recover that exact tail from the confirmed marker, never re-post a
        # decision or infer a new sequence from today's history.
        from .admission import document_marker
        c=self.c;sid=e['submission_id'];base=c.base(sid)
        with self.runtime() as (d,w):
            validate_envelope(c,e,d,current=False)
            ref=c.read(base+'/source-decision.json');verify_source(d,e,ref)
            with c.tree.lock(LOCK, existing=True):
                intent=c.read(base+'/cancel.json');fields(intent,{'decision','source_sha256','envelope_sha256'})
                source=c.read(base+'/cancel-source.json');source_check(source,e['origin'],'aios-cancel')
                h=digest(source)
                if intent['source_sha256']!=h or intent['envelope_sha256']!=digest(e) or c.read(base+'/control-sources/'+h+'.json')!=source:
                    raise Rejected('Saved cancellation intent differs')
                decision=intent['decision']
                if decision.get('issue_id')!=d.deployment.binding('coordination_issue'):raise Rejected('Foreign cancellation decision')
                content=d.admission._comment(decision,d.deployment.binding('human'),'member')
                marker=document_marker(content,SOURCE);fields(marker,{'action','binding'})
                binding=marker['binding'];fields(binding,{'submission','control','source_sha256'})
                seq=binding['control']
                if type(seq)is not int or seq<0 or marker!={'action':'cancel','binding':{'submission':source_ref(e),'control':seq,'source_sha256':h}}:
                    raise Rejected('Saved cancellation authority differs')
                control={'operation':'chat-control','action':'cancel','expected_control_seq':seq,'decision':decision}
                held=self.held_cancel_readback(d,e,ref,control)
                if held is not None:
                    return held
                saved=self.operation(d,e,ref,control)
        result=self.execute(e,saved)
        if not capture_late:
            return result
        # This operation has no business effect and may capture an eligible late
        # handoff after terminal withdrawal. Never call normal advance/release.
        with self.runtime() as (d,w):
            row=d.store.request(e['request_id'],required=False)
            capture=self.operation(d,e,ref,{'operation':'capture','request_id':e['request_id']}) if row and row['phase']=='COMPLETED' and row['receipt'] else None
        if capture:
            observed=self.execute(e,capture)
            if observed.get('captured'):
                with self.runtime() as (d,w):body=d.store.read_blob(observed['handoff']['sha256']).decode()
                return c.make_return(e,'LATE_AFTER_CANCEL',body,{'handoff':observed['handoff'],'remote_stop':'NOT_PROVEN','resume_command':self.resume_command(sid)})
        return result
    def resume_control(self,e,source):
        from .desktop_decisions import confirm
        source_check(source,e['origin'],'aios-resume');c=self.c;sid=e['submission_id'];h=digest(source)
        if c.tree.path(c.base(sid)+'/cancel.json').exists():
            raise Rejected('Terminal cancellation cannot resume')
        rel=c.base(sid)+'/operations/resume-'+h+'.json'
        if c.tree.path(rel).exists():return self.execute(e,c.read(rel))
        with self.runtime() as (d,w):
            validate_envelope(c,e,d);ref=c.read(c.base(sid)+'/source-decision.json');verify_source(d,e,ref)
            with c.tree.lock(LOCK):
                check_head(c,e)
                if rows(d,'CHAT_CANCEL_REQUESTED',sid):raise Rejected('Terminal cancellation cannot resume')
                seq=len(rows(d,'CHAT_CONTROL',sid));binding={'submission':source_ref(e),'control':seq,'source_sha256':h}
                c.write(c.base(sid)+'/control-sources/'+h+'.json',source)
                result=confirm(d,'resume',binding,digest({'action':'resume','binding':binding}),client=self.client)
                if result['disposition']!='CONFIRMED':return result
            saved=extend_operation(d,e,ref,{'operation':'chat-control','action':'resume','expected_control_seq':seq,'decision':result['decision']});c.write(rel,saved)
        # This is a scoped fresh instruction only; it removes no fault/unknown hold.
        return self.execute(e,saved)

    def cancel(self,sid,source):
        from .desktop_decisions import confirm
        e=self.c.envelope(sid);source_check(source,e['origin'],'aios-cancel');c=self.c
        if c.tree.path(c.base(sid)+'/cancel.json').exists():
            if c.read(c.base(sid)+'/cancel-source.json')!=source:raise Rejected('Cancellation source changed; preserve original intent')
            return self.inspect_cancel(e)
        with self.runtime() as (d,w):
            validate_envelope(c,e,d,current=False);ref=c.read(c.base(sid)+'/source-decision.json');verify_source(d,e,ref)
            # Check the saved history before requesting a new member decision.
            with c.tree.lock(LOCK, existing=True):
                prior = rows(d, 'CHAT_CONTROL', sid)
                if rows(d, 'CHAT_CANCEL_REQUESTED', sid):
                    raise Rejected('Existing terminal cancellation requires its saved intent')
                seq = len(prior)
                validate_resume_prefix(d, e, ref, prior, seq)
                binding = {'submission': source_ref(e), 'control': seq, 'source_sha256': digest(source)}
                c.write(c.base(sid)+'/cancel-source.json',source)
                result=confirm(d,'cancel',binding,digest({'action':'cancel','binding':binding}),client=self.client)
                if result['disposition']!='CONFIRMED':return result
                c.cancel_intent_locked(e,source,result['decision'])
        return self.inspect_cancel(e, capture_late=False)


def capture_submission(coordinator,value):
    """One invocation saves already agreed material, then binds actual admission.

    Capture is not a second authorization: exact source/action/target/limits are
    supplied by the original explicit invocation and preserved without defaults.
    """
    fields(value,{'schema','submission_id','origin','source','capture','target','actions','limits'})
    if value['schema']!=1:raise Rejected('Capture version required')
    c=coordinator.c;source_check(value['source'],value['origin'],'aios-submit')
    fields(value['capture'],{'input','intent_id','plan_id','expected_revision','expected_spec_sha256','expected_plan_sha256'})
    args=value['capture'];result=c.summary(args['input'],value['origin'],args['intent_id'],**{k:args[k] for k in ('plan_id','expected_revision','expected_spec_sha256','expected_plan_sha256')})
    plan=c.documents(result['plan_id'],result['revision'])
    with coordinator.runtime() as (d,w):
        e={'schema':1,'submission_id':canonical_uuid(value['submission_id']),'origin':value['origin'],'source':value['source'],'plan':plan,'request_id':uid(plan['plan_id'],{k:plan[k] for k in ('revision','spec_sha256','plan_sha256')}),'domain':d.envelope,'admission_sha256':d.admission.sha,'revision':d.admission.config.get('revision',0),'package_sha256':d.admission.config['source_sha256'],'target':value['target'],'actions':value['actions'],'limits':value['limits'],'cancel_policy':'WITHDRAW_UNSTARTED_RECONCILE_STARTED','final_boundary':'READY_FOR_HUMAN_REVIEW'}
        validate_envelope(c,e,d)
    return e


def parser():
    p=argparse.ArgumentParser(description=__doc__);commands=p.add_subparsers(dest='verb',required=True)
    for name in ('capabilities','summary','submit','resume','inspect','watch','cancel','return-accept'):
        sub=commands.add_parser(name);sub.add_argument('--root',type=Path,required=True)
        if name in ('submit','resume','cancel'):sub.add_argument('--config',type=Path,required=True)
        if name not in ('submit','cancel'):sub.add_argument('--origin',type=Path,required=True)
        if name in ('resume','inspect','watch','cancel'):sub.add_argument('--submission-id',required=True)
        if name=='summary':
            sub.add_argument('--input',type=Path,required=True);sub.add_argument('--intent-id',required=True);sub.add_argument('--plan-id');sub.add_argument('--expected-revision',type=int);sub.add_argument('--expected-spec-sha256');sub.add_argument('--expected-plan-sha256')
        if name=='submit':sub.add_argument('--submission',type=Path,required=True);sub.add_argument('--submission-sha256',required=True)
        if name in ('cancel','resume'):sub.add_argument('--source',type=Path,required=name=='cancel');sub.add_argument('--source-sha256',required=name=='cancel')
        if name=='watch':sub.add_argument('--timeout',type=float,default=30)
        if name=='return-accept':sub.add_argument('--return-id',required=True);sub.add_argument('--payload-sha256',required=True)
    from .work_client import register_native
    register_native(commands)
    return p


def main(argv=None):
    a=parser().parse_args(argv)
    try:
        from .work_client import is_native_command, run_native
        if is_native_command(a.verb):
            result=run_native(a)
            if isinstance(result,int):return result
            print(json.dumps(result,sort_keys=True))
            return 0
        # Native decisions reject task context BEFORE admission/profile construction.
        if a.verb in ('submit','resume','cancel'):
            from .scope import task_context
            if task_context():raise Rejected('Task context cannot submit chat decisions')
            from .installation import isolated_entry
            from .evolution import read
            if a.verb=='submit':
                raw=read_file(a.submission)
                if sha(raw)!=hash_value(a.submission_sha256):raise Rejected('Submitted file hash differs')
                e=strict_json(raw)
                if not isinstance(e,dict) or 'origin' not in e:raise Rejected('Submission origin required')
                origin_check(e['origin'],a.root)
            elif a.verb=='resume':origin_check(strict_json(read_file(a.origin)),a.root)
            isolated_entry(read(a.config),['chat',*(argv or sys.argv[2:])])
            coordinator=Coordinator(a.config,a.root)
            if a.verb=='submit':
                if 'capture' in e:e=capture_submission(coordinator,e)
                result=coordinator.submit(e)
            elif a.verb=='resume':
                source=None
                if a.source or a.source_sha256:
                    if not a.source or not a.source_sha256:raise Rejected('Exact resume source and hash required together')
                    raw=read_file(a.source)
                    if sha(raw)!=hash_value(a.source_sha256):raise Rejected('Resume source hash differs')
                    source=strict_json(raw)
                result=coordinator.resume(a.submission_id,strict_json(read_file(a.origin)),source)
            else:
                raw=read_file(a.source)
                if sha(raw)!=hash_value(a.source_sha256):raise Rejected('Cancellation source hash differs')
                result=coordinator.cancel(a.submission_id,strict_json(raw))
        else:
            origin=strict_json(read_file(a.origin))
            if a.verb=='capabilities':
                result=frontend_capability(origin,a.root)
                if not result['release_permitted_by_return_capability']:raise ReturnCapabilityUnavailable(result)
                print(encode(result).decode(),end='');return 0
            c=Conversation(a.root)
            if a.verb=='summary':result=c.summary(strict_json(read_file(a.input)),origin,a.intent_id,plan_id=a.plan_id,expected_revision=a.expected_revision,expected_spec_sha256=a.expected_spec_sha256,expected_plan_sha256=a.expected_plan_sha256)
            elif a.verb=='return-accept':result=c.accept_return(a.return_id,a.payload_sha256,origin)
            else:
                result=c.inspect(a.submission_id,origin)
                if a.verb=='watch':
                    if not 0<=a.timeout<=30:raise Rejected('Watch must be bounded to 0..30 seconds')
                    deadline=time.monotonic()+a.timeout
                    initial=result
                    while time.monotonic()<deadline:
                        time.sleep(min(.25,max(0,deadline-time.monotonic())))
                        result=c.inspect(a.submission_id,origin)
                        if result!=initial:break
        print(encode(result).decode(),end='');return 0
    except ReturnCapabilityUnavailable as error:
        print(encode({'result':'REJECTED','category':'UNATTENDED_RETURN_UNAVAILABLE','capability':error.capability,'effects':0}).decode(),end='',file=sys.stderr);return 2
    except (Rejected,OSError,HandoffConflictError) as error:
        # No blanket programming-error conversion and no raw provider/private diagnostics.
        print(encode({'result':'REJECTED','category':'CHAT_INPUT_OR_HOLD','reason':str(error) if isinstance(error,Rejected) else 'Owned input unavailable; preserve pending work','next_action':'Read the exact checkpoint; no blind repost or alternate return target.'}).decode(),end='',file=sys.stderr);return 2
