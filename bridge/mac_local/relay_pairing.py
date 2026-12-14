"""Additive P1 preparation and admitted journal; no direct remote tool calls.

Expected references alone are never authenticated ownership. Shared durable
consumers require phased admission and an attributable coordinator observation
of the exact published tool result. An observation is not a server signature.
"""
import base64
import binascii
import hashlib
import re
import time
from datetime import datetime,timezone
from importlib.resources import files
from urllib.parse import urlsplit
from .local import Rejected
from . import relay as R

LIMIT=8192
SCOPE='executor_transport_v1'
REQUEST={'site_id','agent_id','public_key','device_label','scope'}
REFERENCE=REQUEST|{'site_origin','owner_binding'}
CHALLENGE=REFERENCE|{'pairing_version','action','challenge_id','nonce','public_key_fingerprint','created_at','expires_at'}
DEVICE={'agent_id','device_label','public_key_fingerprint','scope','active','created_at','revoked_at','enrollment_id'}
OBLIGATION='withdraw_unstarted_reconcile_started_on_original_executor'
WS='\u0009\u000a\u000b\u000c\u000d\u0020\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff'
ERRORS={400:{'invalid_request','invalid_key','confirmation_required'},401:{'authentication_required','invalid_proof'},
        403:{'owner_required','site_mismatch','origin_mismatch','scope_denied'},404:{'not_found'},405:{'method_not_allowed'},
        409:{'challenge_unavailable','pairing_conflict'},413:{'too_large'},415:{'unsupported_media_type'},503:{'pairing_disabled','unavailable'}}


def reject(code='P1_INVALID_INPUT'):raise Rejected(code)
def shape(v,keys):
    if type(v)is not dict or set(v)!=keys:reject()
def wire(v):
    try:return R.wire(v,limit=LIMIT)
    except Rejected:reject()
def parse(raw):
    try:return R.parse(raw,limit=LIMIT)
    except Rejected:reject()
def scalar(v,maximum=256):
    if type(v)is not str or not 0<len(v)<=maximum or any(ord(c)<32 or ord(c)==127 or 0xD800<=ord(c)<=0xDFFF for c in v):reject()
    return v
def integer(v):
    if type(v)is not int or not 0<=v<=9007199254740991:reject()
    return v
def uuid4(v):
    if type(v)is not str or re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',v) is None:reject()
    return v
def b64(v,length):
    if type(v)is not str:reject()
    try:raw=base64.b64decode(v,validate=True)
    except (ValueError,binascii.Error):reject()
    if len(raw)!=length or base64.b64encode(raw).decode()!=v:reject()
    return raw
def fingerprint(public):
    b64(public,32);return hashlib.sha256(public.encode('ascii')).hexdigest()
def label(v):
    scalar(v,80)
    if v!=v.strip(WS) or len(v.encode('utf-16-le'))//2>80:reject()
    return v
def timestamp(v):
    if type(v)is not str or re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z',v) is None:reject()
    try:d=datetime.fromisoformat(v.replace('Z','+00:00'));delta=d-datetime(1970,1,1,tzinfo=timezone.utc)
    except ValueError:reject()
    return integer(delta.days*86400000+delta.seconds*1000+delta.microseconds//1000)
def now_ms():return int(time.time()*1000)


def public_request(v):
    shape(v,REQUEST);wire(v);scalar(v['site_id'])
    if type(v['agent_id'])is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,79}',v['agent_id']) is None:reject()
    b64(v['public_key'],32);label(v['device_label'])
    if v['scope']!=SCOPE:reject()
    return v

def reference(v):
    shape(v,REFERENCE);public_request({k:v[k] for k in REQUEST});scalar(v['owner_binding']);scalar(v['site_origin'])
    try:p=urlsplit(v['site_origin'])
    except (ValueError,TypeError):reject()
    if (p.scheme!='https' or not p.hostname or p.netloc!=p.hostname or p.path or p.query or p.fragment
            or re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*',p.hostname) is None):reject()
    scalar(v['site_origin']);return v

def confirmation(action,ref):return action+' '+ref['agent_id']+' key '+fingerprint(ref['public_key'])

def challenge(v,ref,*,at=None,fresh=True):
    reference(ref);shape(v,CHALLENGE);wire(v)
    if any(v[k]!=ref[k] for k in REFERENCE):reject('P1_BINDING_MISMATCH')
    if v['pairing_version']!='1' or v['action']!='enroll' or v['public_key_fingerprint']!=fingerprint(ref['public_key']):reject()
    uuid4(v['challenge_id']);uuid4(v['nonce']);created=integer(v['created_at']);expiry=integer(v['expires_at'])
    if expiry!=created+300000:reject()
    if fresh and not created<=integer(now_ms() if at is None else at)<expiry:reject('P1_CHALLENGE_STALE')
    return b'relay-pairing-v1\n'+wire(v)

def challenge_response(v,ref,*,at=None,fresh=True):
    shape(v,{'pairing_version','challenge','proof_message','confirmation','execution_authority'})
    raw=challenge(v['challenge'],ref,at=at,fresh=fresh)
    if v['pairing_version']!='1' or v['execution_authority'] is not False or v['confirmation']!=confirmation('enroll',ref):reject()
    if type(v['proof_message'])is not str or v['proof_message'].encode('utf-8',errors='surrogatepass')!=raw:reject('P1_PROOF_MESSAGE_MISMATCH')
    return raw

def enrollment_request(v,ref,c,*,at=None,fresh=False):
    shape(v,{'site_id','challenge_id','proof','confirmation'});raw=challenge(c,ref,at=at,fresh=fresh)
    if v['site_id']!=ref['site_id'] or v['challenge_id']!=c['challenge_id'] or v['confirmation']!=confirmation('enroll',ref):reject('P1_BINDING_MISMATCH')
    proof=b64(v['proof'],64)
    from .relay_crypto import verify
    verify(b64(ref['public_key'],32),raw,proof)
    return v

def revocation_request(v,ref):
    reference(ref);shape(v,{'site_id','request_id','agent_id','public_key_fingerprint','confirmation'});uuid4(v['request_id'])
    if (v['site_id']!=ref['site_id'] or v['agent_id']!=ref['agent_id'] or v['public_key_fingerprint']!=fingerprint(ref['public_key'])
            or v['confirmation']!=confirmation('revoke',ref)):reject('P1_BINDING_MISMATCH')
    return v

def device(v,ref,previous=None):
    reference(ref);shape(v,DEVICE);wire(v)
    if any(v[k]!=ref[k] for k in ('agent_id','device_label','scope')) or v['public_key_fingerprint']!=fingerprint(ref['public_key']):reject('P1_BINDING_MISMATCH')
    uuid4(v['enrollment_id']);created=timestamp(v['created_at'])
    if type(v['active'])is not bool:reject()
    if v['active']:
        if v['revoked_at'] is not None:reject()
    elif v['revoked_at'] is None or timestamp(v['revoked_at'])<created:reject()
    if previous is not None:
        device(previous,ref)
        if any(previous[k]!=v[k] for k in DEVICE-{'active','revoked_at'}):reject('P1_RECEIPT_CONFLICT')
        if not previous['active'] and (v['active'] or v['revoked_at']!=previous['revoked_at']):reject('P1_REVOKED_NONREACTIVATION')
    return v

def receipt(action,v,ref,request,*,c=None,previous=None,known_device=None):
    if action not in ('enroll','revoke'):reject()
    common={'pairing_version','site_id','owner_binding','duplicate','device','execution_authority'}
    keys=common|({'enrollment_id','enrolled_at'} if action=='enroll' else {'revocation_id','recorded_at','outstanding_work','issued_envelopes'})
    shape(v,keys);wire(v);reference(ref)
    if v['pairing_version']!='1' or v['execution_authority'] is not False or type(v['duplicate'])is not bool:reject()
    if v['site_id']!=ref['site_id'] or v['owner_binding']!=ref['owner_binding']:reject('P1_BINDING_MISMATCH')
    device(v['device'],ref,known_device)
    if action=='enroll':
        enrollment_request(request,ref,c)
        if v['enrollment_id']!=request['challenge_id'] or v['device']['enrollment_id']!=v['enrollment_id'] or v['enrolled_at']!=v['device']['created_at']:reject('P1_RECEIPT_CONFLICT')
        if not c['created_at']<=timestamp(v['enrolled_at'])<c['expires_at']:reject()
    else:
        revocation_request(request,ref)
        if v['revocation_id']!=request['request_id'] or v['device']['active'] or timestamp(v['recorded_at'])<timestamp(v['device']['revoked_at']):reject()
        if v['outstanding_work']!=OBLIGATION or v['issued_envelopes']!='cannot_recall':reject()
    if previous is not None:
        receipt(action,previous,ref,request,c=c)
        if {k:x for k,x in v.items() if k not in ('duplicate','device')}!={k:x for k,x in previous.items() if k not in ('duplicate','device')}:reject('P1_RECEIPT_CONFLICT')
        device(v['device'],ref,previous['device'])
    return v

def status(v,refs):
    if type(refs)is not list or not 1<=len(refs)<=20:reject()
    for ref in refs:reference(ref)
    shape(v,{'pairing_version','site_id','site_origin','owner_binding','enrollment_enabled','revocation_ui_enabled','scope','devices'});wire(v)
    for ref in refs:
        if any(ref[k]!=v[k] for k in ('site_id','site_origin','owner_binding','scope')):reject('P1_BINDING_MISMATCH')
    if v['pairing_version']!='1' or type(v['enrollment_enabled'])is not bool or type(v['revocation_ui_enabled'])is not bool:reject()
    if type(v['devices'])is not list or len(v['devices'])>20:reject()
    lookup={(r['agent_id'],fingerprint(r['public_key'])):r for r in refs}
    if len(lookup)!=len(refs) or len({r['agent_id'] for r in refs})!=len(refs) or len({r['public_key'] for r in refs})!=len(refs):reject()
    seen=set();times=[];active=0
    for d in v['devices']:
        shape(d,DEVICE);scalar(d['agent_id'],80);scalar(d['public_key_fingerprint'],64);key=(d['agent_id'],d['public_key_fingerprint'])
        if key not in lookup or key in seen:reject('P1_UNEXPECTED_DEVICE')
        device(d,lookup[key]);seen.add(key);times.append(timestamp(d['created_at']));active+=d['active']
    if times!=sorted(times,reverse=True) or active>1:reject()
    return v

def error_response(http_status,raw):
    v=parse(raw);shape(v,{'error','message'});scalar(v['message'],2000)
    if type(http_status)is not int or http_status not in ERRORS or type(v['error'])is not str or v['error'] not in ERRORS[http_status]:reject()
    return {'kind':'ERROR_RESPONSE','status':http_status,'code':v['error'],'execution_authority':False}


class UnavailableSigner:
    def sign_bound(self,ref,message):reject('P1_SIGNER_UNAVAILABLE')


class SyntheticSigner:
    """Published RFC8032 test key only. Never accepts, returns or stores a real key."""
    def __init__(self,domain):
        self.domain=domain;self.calls=0;self.check()
    def check(self):
        self.domain.check()
        if self.domain.mode!='TEST_ONLY' or not self.domain.admission or not self.domain.admission.test:reject('P1_SYNTHETIC_ADMISSION_REQUIRED')
    def sign_bound(self,ref,message):
        self.check()
        public='11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='
        if ref['public_key']!=public:reject('P1_SYNTHETIC_KEY_MISMATCH')
        from .relay_crypto import sign
        self.calls+=1
        return sign(bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),message)


def prepare_enrollment(value,ref,*,signer=None,clock=now_ms):
    start=clock();started=time.monotonic();raw=challenge_response(value,ref,at=start)
    if signer is None:signer=UnavailableSigner()
    signature=signer.sign_bound(ref,raw)
    # A slow signer or wall-clock discontinuity cannot turn stale material into
    # a prepared request. No execution authority is created at either check.
    after=clock();elapsed=(time.monotonic()-started)*1000
    if after<start or elapsed<0 or abs((after-start)-elapsed)>1000:reject('P1_CLOCK_DISCONTINUITY')
    challenge_response(value,ref,at=after)
    request={'site_id':ref['site_id'],'challenge_id':value['challenge']['challenge_id'],
             'proof':base64.b64encode(signature).decode(),'confirmation':confirmation('enroll',ref)}
    enrollment_request(request,ref,value['challenge'],at=after,fresh=True)
    return request


MCP_DESCRIPTOR_SHA='d3333175b958b853f50aae1e4b560ebe3e21686427640961802498c5c03969ad'


def mcp_descriptor():
    return R.parse(files('bridge.mac_local').joinpath('data/relay/pairing-mcp-P1.json').read_bytes(),limit=16384)


def mcp_request(intent):
    action=intent['action'];descriptor=mcp_descriptor()['tools'].get(action)
    if descriptor is None:reject('P1_ACTION_INVALID')
    args={} if action=='status' else intent['request']
    if set(args)!=set(descriptor['input_schema']['required']):reject('P1_TOOL_ARGUMENTS_INVALID')
    if any(type(v)is not str for v in args.values()):reject('P1_TOOL_ARGUMENTS_INVALID')
    if action=='challenge' and args['scope']!=SCOPE:reject('P1_TOOL_ARGUMENTS_INVALID')
    return {'tool':descriptor['qualified_name'],'arguments':args}


def mcp_result(wrapper):
    """A tool observation is not authentication; that is checked separately."""
    if type(wrapper)is not dict or not set(wrapper)<= {'structuredContent','content','isError','error','jsonrpc','id','_meta'}:reject('P1_TOOL_RESULT_INVALID')
    R.wire(wrapper,limit=8192)
    if 'isError' in wrapper and type(wrapper['isError'])is not bool:reject('P1_TOOL_RESULT_INVALID')
    if wrapper.get('error') is not None:
        error=wrapper['error']
        if type(error)is not dict or type(error.get('data'))is not dict:reject('P1_TOOL_ERROR_INVALID')
        reason=error['data'].get('reason');scalar(reason)
        if len(reason)>128:reject('P1_TOOL_ERROR_INVALID')
        return None,reason
    if wrapper.get('isError'):reject('P1_TOOL_ERROR_UNCLASSIFIED')
    value=wrapper.get('structuredContent');content=wrapper.get('content')
    if type(value)is not dict or type(content)is not list or len(content)!=1:reject('P1_TOOL_RESULT_INVALID')
    item=content[0]
    if type(item)is not dict or set(item)!={'type','text'} or item['type']!='text' or type(item['text'])is not str:reject('P1_TOOL_RESULT_INVALID')
    if parse(item['text'].encode())!=value:reject('P1_TOOL_CONTENT_MISMATCH')
    wire(value);return value,None


def observation_binding(domain,intent,wrapper):
    from .admission import digest
    request=mcp_request(intent);ref=intent['reference']
    return {'schema':1,'qualification':'CONFIGURED_MEMBER_COORDINATOR_TOOL_OBSERVATION_NOT_SERVER_SIGNATURE',
            'descriptor_sha256':MCP_DESCRIPTOR_SHA,'operation_id':intent['operation_id'],**request,
            'reference':ref,'handoff_sha256':digest(intent),'wrapper_sha256':digest(wrapper),
            'source_sha256':domain.admission.config['source_sha256'],
            'candidate_source_sha256':domain.admission.config['candidate_source_sha256'],
            'admission_sha256':domain.admission.sha,'envelope':domain.envelope}


class ParentAdapter:
    """Read back the configured member's exact coordinator observation.

    The managed OAuth call is observed by the parent. This source channel is an
    attributed coordinator attestation, not cryptographic server provenance.
    Caller JSON/booleans and tool exposure provide no authentication.
    """
    def verify(self,domain,intent,value,provenance):
        if domain is None:reject('P1_AUTHENTICATED_OBSERVATION_REQUIRED')
        shape(provenance,{'operation_id','wrapper','observation_ref'})
        uuid4(provenance['operation_id'])
        from .conversation import rows
        from .admission import document_marker
        saved=rows(domain,'P1_HANDOFF',provenance['operation_id'])
        if len(saved)!=1:reject('P1_ORIGINAL_OPERATION_REQUIRED')
        handoff=saved[0]
        inner={'action':handoff['action'],'reference':handoff['reference'],'request':handoff['request'],'challenge':handoff['challenge']}
        status_inner={'action':'status','references':[handoff['reference']]}
        if intent not in (handoff,inner,status_inner):reject('P1_BINDING_MISMATCH')
        observed,error=mcp_result(provenance['wrapper'])
        if observed!=value:reject('P1_TOOL_CONTENT_MISMATCH')
        expected={'action':'parent-observation','binding':observation_binding(domain,handoff,provenance['wrapper'])}
        content=domain.admission._comment(provenance['observation_ref'],domain.deployment.binding('human'),'member')
        if document_marker(content,'AIEB-PARENT-OBSERVATION-V1')!=expected:reject('P1_UNAUTHENTICATED_RECEIPT')
        return {'qualification':expected['binding']['qualification'],'observation_ref':provenance['observation_ref'],
                'descriptor_sha256':MCP_DESCRIPTOR_SHA,'request_sha256':R.sha(wire(handoff)),
                'response_sha256':R.sha(wire(value)),'source_sha256':domain.admission.config['source_sha256']}


def attest_mcp(domain,operation_id,wrapper,*,client=None,checkpoint=lambda _:None):
    """Explicit configured-member coordinator attestation, separate from import.

    Called by the shipped coordinator after observing its own tool result. The
    member is the accountable observer; this is not a server signature.
    """
    j=Journal(domain);old=j.rows('P1_HANDOFF',uuid4(operation_id))
    if len(old)!=1 or not j.rows('P1_TOOL_SEND_INTENT',operation_id):reject('P1_ORIGINAL_OPERATION_REQUIRED')
    intent=old[0];mcp_result(wrapper)
    binding=observation_binding(domain,intent,wrapper)
    from .desktop_decisions import confirm
    from .admission import digest
    confirmation=confirm(domain,'parent-observation',binding,digest({'action':'parent-observation','binding':binding}),client=client,checkpoint=checkpoint)
    if confirmation['disposition']!='CONFIRMED':
        j.unknown(operation_id);return {'state':'PARENT_OBSERVATION_UNKNOWN','operation_id':operation_id,'execution_authority':False}
    return {'state':'COORDINATOR_ATTESTED','operation_id':operation_id,'observation_ref':confirmation['decision'],'execution_authority':False}


def consume_mcp(domain,operation_id,wrapper,observation_ref):
    """Import only an independently read-back, already authored observation."""
    j=Journal(domain);old=j.rows('P1_HANDOFF',uuid4(operation_id))
    if len(old)!=1:reject('P1_ORIGINAL_OPERATION_REQUIRED')
    intent=old[0];value,error=mcp_result(wrapper)
    provenance={'operation_id':operation_id,'wrapper':wrapper,'observation_ref':observation_ref}
    if error is not None:
        evidence=j.adapter.verify(domain,intent,None,provenance)
        with domain.store.db:domain.store.event('P1_REMOTE_ERROR',operation_id,{'reason':error,'evidence':evidence})
        return {'state':'REMOTE_ERROR','reason':error,'operation_id':operation_id,'execution_authority':False}
    return {**j.receive(operation_id,value,provenance),'operation_id':operation_id}


def receive_mcp(operation_id,consumer,*,fd=0,output=None):
    """Bounded coordinator stdin; metadata only, no arbitrary receipt file."""
    import os,sys,termios,time,tty,uuid
    from .relay_provisioning import read_frame
    uuid4(operation_id);output=output or sys.stdout;prior=None;channel=str(uuid.uuid4())
    def emit(v):output.write(__import__('json').dumps(v,sort_keys=True)+'\n');output.flush()
    try:
        if os.isatty(fd):
            prior=termios.tcgetattr(fd);tty.setraw(fd,termios.TCSAFLUSH)
            if termios.tcgetattr(fd)[3]&(termios.ECHO|termios.ECHONL):reject('P1_NO_ECHO_UNAVAILABLE')
        emit({'status':'READY','operation_id':operation_id,'channel':channel,'max_bytes':8192,'deadline_seconds':10})
        v=R.parse(read_frame(fd,time.monotonic()+10),limit=8192)
        shape(v,{'schema','operation_id','channel','tool','arguments','wrapper','observation_ref'})
        if type(v['schema'])is not int or v['schema']!=1 or v['operation_id']!=operation_id or v['channel']!=channel:reject('P1_CHANNEL_MISMATCH')
        result=consumer(v);emit({'status':'P1_OBSERVATION_COMMITTED',**result});return 0
    finally:
        if prior is not None:termios.tcsetattr(fd,termios.TCSAFLUSH,prior)


class FixtureParentAdapter(ParentAdapter):
    """Injected external attestation in isolated admission only; no live selector."""
    def __init__(self,domain):
        if not domain.admission.test or domain.mode!='TEST_ONLY':reject('P1_SYNTHETIC_ADMISSION_REQUIRED')
        self.domain=domain;self.calls={}
    def delivered(self,intent,value):
        key=R.sha(wire(intent))+':'+R.sha(wire(value));self.calls[key]=(intent,value)
        return {'fixture_call':key}
    def verify(self,domain,intent,value,provenance):
        if domain is not self.domain or not domain.admission.test:reject('P1_SYNTHETIC_ADMISSION_REQUIRED')
        shape(provenance,{'fixture_call'});key=provenance['fixture_call']
        if self.calls.get(key)!=(intent,value):reject('P1_UNAUTHENTICATED_RECEIPT')
        return {'qualification':'SYNTHETIC_EXTERNAL_ATTESTATION','request_sha256':R.sha(wire(intent)),
                'response_sha256':R.sha(wire(value)),'source_sha256':domain.admission.config['source_sha256']}


def action_binding(operation_id, action, ref, request, challenge_value, admission_sha):
    from .admission import digest
    return {'operation_id': operation_id, 'action': action, 'reference_sha256': digest(ref),
            'request_sha256': digest(request), 'challenge_sha256': digest(challenge_value),
            'admission_sha256': admission_sha}


def verify_action_decision(domain, decision, expected):
    if decision is None:
        reject('P1_ACTION_AUTHORITY_REQUIRED')
    from .admission import document_marker
    content = domain.admission._comment(decision, domain.deployment.binding('human'), 'member')
    if document_marker(content, 'AIEB-P1-ACTION-V1') != expected:
        reject('P1_ACTION_AUTHORITY_MISMATCH')


class Journal:
    """P1 intents and authenticated observations in the existing writer."""
    def __init__(self,domain,*,adapter=None):
        self.d=domain;self.adapter=adapter or ParentAdapter();self.check()
        if type(self.adapter)is not ParentAdapter and (type(self.adapter)is not FixtureParentAdapter or not domain.admission.test):reject('P1_PRODUCTION_INJECTION_REJECTED')
    def check(self):
        self.d.require_writer()
        if not self.d.admission:reject('P1_SETUP_ADMISSION_REQUIRED')
        if not self.d.admission.test or self.d.admission.config.get('relay',{}).get('schema')==2:
            from .relay_admission import require_setup
            require_setup(self.d)
    def rows(self,kind,key):
        from .conversation import rows
        return rows(self.d,kind,key)
    def intent(self,action,ref,request,*,c=None):
        self.check();reference(ref)
        if action=='enroll':enrollment_request(request,ref,c);key=request['challenge_id']
        elif action=='revoke':revocation_request(request,ref);key=request['request_id']
        else:reject()
        value={'action':action,'reference':ref,'request':request,'challenge':c}
        if action=='revoke' and c is not None:reject()
        wire(value);old=self.rows('P1_INTENT',key)
        if old:
            if old[0]!=value:reject('P1_OPERATION_CONFLICT')
        else:
            # Unknown requests retain their original ID; there is no fresh-ID
            # workaround after a possible effect, even if the key/label changes.
            for row in self.d.store.db.execute("SELECT key,data FROM events WHERE kind='P1_INTENT'"):
                old_value=R.parse(row['data'].encode(),limit=LIMIT)
                if (old_value['action']==action and all(old_value['reference'][k]==ref[k] for k in ('site_id','site_origin','owner_binding','agent_id'))
                        and self.rows('P1_UNKNOWN',row['key']) and not self.rows('P1_RECEIPT',row['key'])):reject('P1_ORIGINAL_OPERATION_REQUIRED')
            with self.d.store.db:self.d.store.event('P1_INTENT',key,value)
        if action=='revoke' and self.d.admission.config.get('relay',{}).get('schema')==2:
            from .relay_admission import withdraw_scope
            withdraw_scope(self.d,self.d.admission.config['relay']['admission']['scope_id'],'REMOTE_REVOKE')
        return key
    def unknown(self,key):
        self.check();uuid4(key)
        if not (self.rows('P1_INTENT',key) or self.rows('P1_HANDOFF',key)):reject()
        if not self.rows('P1_UNKNOWN',key):
            with self.d.store.db:self.d.store.event('P1_UNKNOWN',key,{'state':'OUTCOME_UNKNOWN','retry_identity':'ORIGINAL_ONLY'})
    def cancel(self,key):
        self.check();uuid4(key)
        if not (self.rows('P1_INTENT',key) or self.rows('P1_HANDOFF',key)):reject()
        if not self.rows('P1_CANCEL',key):
            with self.d.store.db:self.d.store.event('P1_CANCEL',key,{'state':'CANCELLED_RECONCILE','execution_authority':False})
    def observe(self,key,value,*,provenance=None):
        self.check();uuid4(key);intents=self.rows('P1_INTENT',key)
        if not intents:reject()
        intent=intents[0];ref=intent['reference'];previous=self.rows('P1_RECEIPT',key)
        attested=self.authenticate(intent,value,provenance)
        receipt(intent['action'],value,ref,intent['request'],c=intent['challenge'],previous=previous[-1] if previous else None)
        device_key,known=self.check_device(ref,value['device'])
        with self.d.store.db:
            if not previous or previous[-1]!=value:self.d.store.event('P1_RECEIPT',key,value)
            if known!=value['device']:self.d.store.event('P1_DEVICE',device_key,{'reference':ref,'device':value['device']})
            if attested:self.d.store.event('P1_AUTHENTICATED_DEVICE',fingerprint(ref['public_key']),{'intent_id':key,**attested})
        if self.rows('P1_CANCEL',key) and self.d.admission.config.get('relay',{}).get('schema')==2:
            from .relay_admission import withdraw_scope
            withdraw_scope(self.d,self.d.admission.config['relay']['admission']['scope_id'],'ENROLLMENT_CANCELLED')
        return {'state':'CANCELLED_RECONCILE' if self.rows('P1_CANCEL',key) else ('ACTIVE_OBSERVED' if value['device']['active'] else 'REVOKED_OBSERVED'),
                'execution_authority':False,'pairing':False,'outstanding_work':OBLIGATION,'issued_envelopes':'cannot_recall'}


    def check_device(self,ref,value):
        device(value,ref);scope=('site_id','site_origin','owner_binding');key=R.sha(wire({k:ref[k] for k in (*scope,'agent_id')}))
        latest={}
        for row in self.d.store.db.execute("SELECT key,data FROM events WHERE kind='P1_DEVICE' ORDER BY seq"):
            latest[row['key']]=R.parse(row['data'].encode(),limit=LIMIT)
        known=None
        for saved_key,saved in latest.items():
            if any(saved['reference'][k]!=ref[k] for k in scope):continue
            if saved_key==key:
                known=saved['device'];device(value,ref,known)
            elif (saved['device']['public_key_fingerprint']==value['public_key_fingerprint']
                    or (saved['device']['active'] and value['active'])):reject('P1_KEY_CONFLICT')
        return key,known
    def observe_status(self,value,refs,*,provenance=None):
        self.check();status(value,refs)
        self.authenticate({'action':'status','references':refs},value,provenance)
        lookup={r['agent_id']:r for r in refs}
        # A status is only observed evidence. Missing devices do not erase prior
        # receipts, unknown intents, revoked tombstones or original job bindings.
        with self.d.store.db:
            for d in sorted(value['devices'],key=lambda x:x['active']):
                ref=lookup[d['agent_id']];key,known=self.check_device(ref,d)
                if known!=d:self.d.store.event('P1_DEVICE',key,{'reference':ref,'device':d})
        return {'state':'STATUS_OBSERVED','pairing':False,'execution_authority':False}

    def authenticate(self,intent,value,provenance):
        if self.d.admission.test and self.d.admission.config.get('relay',{}).get('schema')!=2:return None
        return self.adapter.verify(self.d,intent,value,provenance)

    def prepare(self,operation_id,action,ref,request,*,challenge_value=None,decision=None):
        self.check();uuid4(operation_id);reference(ref)
        if self.d.admission.config.get('relay',{}).get('schema')==2:
            expected=action_binding(operation_id,action,ref,request,challenge_value,self.d.admission.sha)
            verify_action_decision(self.d,decision,expected)
            if not self.rows('P1_ACTION_AUTHORITY',operation_id):
                with self.d.store.db:self.d.store.event('P1_ACTION_AUTHORITY',operation_id,{'decision':decision,'binding':expected})
        if action=='challenge':
            public_request(request)
            if request!={k:ref[k] for k in REQUEST} or challenge_value is not None:reject()
        elif action=='status':
            shape(request,{'site_id'})
            if request['site_id']!=ref['site_id'] or challenge_value is not None:reject()
        elif action in ('enroll','revoke'):
            key=self.intent(action,ref,request,c=challenge_value)
            if key!=operation_id:reject('P1_ORIGINAL_OPERATION_REQUIRED')
        else:reject()
        value={'schema':1,'operation_id':operation_id,'action':action,'reference':ref,'request':request,
               'challenge':challenge_value,'admission_sha256':self.d.admission.sha,'envelope':self.d.envelope}
        old=self.rows('P1_HANDOFF',operation_id)
        if old and old!=[value]:reject('P1_OPERATION_CONFLICT')
        if not old:
            for row in self.d.store.db.execute("SELECT key,data FROM events WHERE kind='P1_HANDOFF'"):
                prior=R.parse(row['data'].encode(),limit=32768)
                if prior['action']==action and prior['reference']==ref and not self.rows('P1_OBSERVATION',row['key']):reject('P1_ORIGINAL_OPERATION_REQUIRED')
            with self.d.store.db:self.d.store.event('P1_HANDOFF',operation_id,value)
        return {**value,'remote_call':'NOT_PERFORMED','execution_authority':False}

    def dispatch(self,operation_id):
        self.check();uuid4(operation_id);saved=self.rows('P1_HANDOFF',operation_id)
        if len(saved)!=1:reject('P1_ORIGINAL_OPERATION_REQUIRED')
        intent=saved[0]
        if intent['admission_sha256']!=self.d.admission.sha or intent['envelope']!=self.d.envelope:reject('P1_BINDING_MISMATCH')
        authority=self.rows('P1_ACTION_AUTHORITY',operation_id)
        if len(authority)!=1:reject('P1_ACTION_AUTHORITY_REQUIRED')
        expected=action_binding(operation_id,intent['action'],intent['reference'],intent['request'],intent['challenge'],self.d.admission.sha)
        if authority[0]['binding']!=expected:reject('P1_ACTION_AUTHORITY_MISMATCH')
        verify_action_decision(self.d,authority[0]['decision'],expected)
        if self.rows('P1_CANCEL',operation_id):reject('P1_CANCELLED_RECONCILIATION_ONLY')
        if intent['action']=='challenge' and self.rows('P1_TOOL_SEND_INTENT',operation_id):reject('P1_CHALLENGE_ORIGINAL_OUTCOME_REQUIRED')
        call=mcp_request(intent)
        if not self.rows('P1_TOOL_SEND_INTENT',operation_id):
            with self.d.store.db:self.d.store.event('P1_TOOL_SEND_INTENT',operation_id,call)
        elif self.rows('P1_TOOL_SEND_INTENT',operation_id)!=[call]:reject('P1_OPERATION_CONFLICT')
        return {'status':'P1_CALL_RELEASED','operation_id':operation_id,**call,'execution_authority':False}

    def receive(self,operation_id,value,provenance):
        self.check();uuid4(operation_id);old=self.rows('P1_HANDOFF',operation_id)
        if len(old)!=1:reject('P1_ORIGINAL_OPERATION_REQUIRED')
        intent=old[0]
        if intent['admission_sha256']!=self.d.admission.sha or intent['envelope']!=self.d.envelope:reject('P1_BINDING_MISMATCH')
        ref=intent['reference'];action=intent['action']
        # The trusted adapter verifies the exact stored handoff and response.
        evidence=self.adapter.verify(self.d,intent,value,provenance)
        if action=='challenge':
            challenge_response(value,ref)
            result={'state':'CHALLENGE_OBSERVED','execution_authority':False}
        elif action=='status':
            inner={'action':'status','references':[ref]}
            proof=self.adapter.delivered(inner,value) if type(self.adapter)is FixtureParentAdapter else provenance
            result=self.observe_status(value,[ref],provenance=proof)
        else:
            inner=self.rows('P1_INTENT',operation_id)[0]
            proof=self.adapter.delivered(inner,value) if type(self.adapter)is FixtureParentAdapter else provenance
            result=self.observe(operation_id,value,provenance=proof)
        observation={'response':value,'evidence':evidence}
        history=self.rows('P1_OBSERVATION',operation_id)
        if action=='challenge' and history and history[0]['response']!=value:reject('P1_RECEIPT_CONFLICT')
        if not history or history[-1]!=observation:
            with self.d.store.db:self.d.store.event('P1_OBSERVATION',operation_id,observation)
        return result

    def inspect(self,key):
        self.check();uuid4(key)
        return {'operation_id':key,'intent':bool(self.rows('P1_HANDOFF',key) or self.rows('P1_INTENT',key)),
                'observation':bool(self.rows('P1_OBSERVATION',key)),'unknown':bool(self.rows('P1_UNKNOWN',key)),
                'cancelled':bool(self.rows('P1_CANCEL',key)),'remote_status_freshness':'NOT_INFERRED',
                'obligations':OBLIGATION,'execution_authority':False}


def fixture():return parse(files('bridge.mac_local').joinpath('data/relay/pairing-P1.json').read_bytes())
def synthetic_check():
    v=fixture();ref={k:v['challenge_response']['challenge'][k] for k in REFERENCE};c=v['challenge_response']['challenge']
    public_request(v['request']);raw=challenge_response(v['challenge_response'],ref,at=c['created_at'])
    if R.sha(wire(c))!=v['canonical_challenge_sha256'] or R.sha(raw)!=v['proof_message_sha256']:reject()
    enrollment_request(v['enrollment'],ref,c)
    receipt('enroll',v['enrollment_response'],ref,v['enrollment'],c=c)
    receipt('enroll',v['enrollment_replay_response'],ref,v['enrollment'],c=c,previous=v['enrollment_response'])
    receipt('revoke',v['revocation_response'],ref,v['revocation'],known_device=v['enrollment_response']['device'])
    return {'schema':1,'mode':'SYNTHETIC_ONLY','pairing_version':'1','fixture_proof_verified':True,'fixture_challenge_expired_now':now_ms()>=c['expires_at'],
            'proof_message_sha256':R.sha(raw),'owner_authentication':'NONE_EXPECTED_FIXTURE_ONLY','network_calls':0,'credential_access':False,'effects':0,'pairing':False,'execution_authority':False}


def validate_document(raw):
    # The local wrapper includes comparison references in addition to the
    # transport object. Each actual P1 request/response retains its 8192 bound.
    try:v=R.parse(raw,limit=32768)
    except Rejected:reject()
    shape(v,{'kind','reference','request','response','challenge'});kind=v['kind'];ref=v['reference']
    wire(v['request']);wire(v['response']);wire(v['challenge'])
    if kind=='challenge':
        public_request(v['request']);reference(ref)
        if v['request']!={k:ref[k] for k in REQUEST} or v['challenge'] is not None:reject()
        challenge_response(v['response'],ref)
    elif kind in ('enroll','revoke'):
        if kind=='revoke' and v['challenge'] is not None:reject()
        receipt(kind,v['response'],ref,v['request'],c=v['challenge'])
    elif kind=='status':
        if v['request'] is not None or v['challenge'] is not None:reject()
        status(v['response'],ref)
    elif kind=='error':
        if ref is not None or v['request'] is not None or v['challenge'] is not None:reject()
        shape(v['response'],{'status','body'});error_response(v['response']['status'],wire(v['response']['body']))
    else:reject()
    return {'valid':True,'kind':kind,'authority':'NONE_PURE_VALIDATION','owner_authentication':'NONE_EXPECTED_REFERENCE_ONLY','effects':0,'pairing':False,'execution_authority':False}
