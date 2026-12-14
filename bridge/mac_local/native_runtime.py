"""Bound native credential-use provider; no UI or secret discovery in the worker.

Protected native grants are separate from storage, enrollment and business
approval. JSON receipts are evidence, never authorization to create a grant.
"""
import base64
from contextlib import contextmanager
from importlib.resources import files
import uuid
import time
from . import native_credentials as N,relay as R,relay_pairing as P
from .relay_provisioning import Binding


def source_sha():return R.sha(files('bridge.mac_local').joinpath('data/native/CredentialHelper.swift').read_bytes())


def save_use_binding(domain,session,value,result):
    domain.require_writer()
    grant=result.get('grant')
    if type(grant)is not dict or grant.get('operation_id')!=value['operation_id']:raise N.HelperError('USE_GRANT_REQUIRED')
    scoped=value['action']=='grant-scope'
    record={'schema':2 if scoped else 1,'binding':session.binding.identity(),'envelope':domain.envelope,
            'helper':str(session.path),'helper_sha256':session.helper_sha256,'source_sha256':source_sha(),
            'public_reference':value['public_reference'],'grant':grant,'execution_authority':False}
    if scoped:
        from .relay_admission import append,get_scope
        scope=get_scope(domain);a=value['public_input']['authority']
        if result.get('authority')!=a:raise N.HelperError('CREDENTIAL_AUTHORITY_CHANGED')
        record['scope_id']=scope['scope_id']
        append(domain,'CREDENTIAL_AUTHORITY',scope['scope_id'],{'scope_sha256':R.sha(R.wire(scope)+b'\n'),
            'envelope':domain.envelope,'admission_sha256':domain.admission.sha,'public_reference':value['public_reference'],
            'key_operation_id':scope['key_operation_id'],'gate_operation_id':scope['gate_operation_id'],
            'authority':a,'initial_grant_id':grant['operation_id']})
    from .conversation import rows
    old=rows(domain,'CREDENTIAL_USE_BINDING',value['operation_id'])
    if old and old[-1]!=record:raise N.HelperError('OPERATION_CONFLICT')
    if not old:
        with domain.store.db:domain.store.event('CREDENTIAL_USE_BINDING',value['operation_id'],record)


class LocalUseSession(N.SyntheticSession):
    """One bounded no-dialog native worker invocation, using protected items."""
    route='--use-fd';mode='LOCAL_USE'
    def __init__(self,*args,domain,**kwargs):
        from .relay_connection import production_guard
        production_guard(domain.admission.config,domain) # Before helper or item access.
        from .relay_admission import helper_context
        from .relay_admission import validate_transport
        _,_,terminal=validate_transport(domain)
        super().__init__(*args,_reviewed_context=helper_context(domain,'return' if terminal else 'worker'),**kwargs)


class Credentials:
    def __init__(self,domain,record,*,isolated_session=None):
        self.domain=domain;self.record=record;self.isolated_session=isolated_session
        self.check()
    def check(self):
        d=self.domain
        if not d.admission:raise N.HelperError('ADMITTED_CREDENTIAL_BINDING_REQUIRED')
        if d.admission.test:
            if d.mode!='TEST_ONLY' or type(self.isolated_session) not in (N.SyntheticActionSession,N.SyntheticItemStore):raise N.HelperError('SYNTHETIC_ADMISSION_REQUIRED')
        else:
            from .relay_connection import production_guard
            production_guard(d.admission.config)
            if self.isolated_session is not None:raise N.HelperError('PRODUCTION_INJECTION_REJECTED')
        r=self.record;P.shape(r,{'schema','binding','envelope','helper','helper_sha256','source_sha256','public_reference','grant','execution_authority'}|({'scope_id'} if r.get('schema')==2 else set()))
        if r['schema']==2:
            from .relay_admission import validate_transport
            validate_transport(d,r['scope_id'])
        else:d.require_writer()
        b=Binding(**r['binding']);b.check();c=d.admission.config['relay'];P.reference(r['public_reference'])
        if r['envelope']!=d.envelope or r['source_sha256']!=source_sha() or r['execution_authority'] is not False:raise N.HelperError('CREDENTIAL_BINDING_MISMATCH')
        if (b.site_id,b.site_origin,b.owner_id,b.device_id)!=(c['relay_id'],c['site_origin'],c['owner_id'],c['device_id']):raise N.HelperError('CREDENTIAL_BINDING_MISMATCH')
        from .conversation import rows
        g=r['grant'];P.shape(g,{'operation_id','request_sha256','binding','key_operation_id','gate_operation_id','public_key','helper_sha256','source_sha256','created_at','expires_at','started_uptime_ms','revoked','scope','execution_authority'}|({'authority_id','authority_sha256','generation'} if r['schema']==2 else set()))
        key=P.uuid4(g['operation_id']);ref=r['public_reference']
        if (g['binding']!=b.identity() or g['helper_sha256']!=r['helper_sha256'] or g['source_sha256']!=r['source_sha256'] or
            g['public_key']!=ref['public_key'] or g['revoked'] is not False or g['execution_authority'] is not False or g['scope']!='fixed_site_transport_only' or
            (ref['site_id'],ref['site_origin'],ref['owner_binding'],ref['agent_id'])!=(b.site_id,b.site_origin,b.owner_id,b.device_id)):
            raise N.HelperError('CREDENTIAL_BINDING_MISMATCH')
        if not rows(d,'CREDENTIAL_RECEIPT',key) or rows(d,'CREDENTIAL_USE_BINDING',key)!=[r]:raise N.HelperError('USE_GRANT_REQUIRED')
        for row in d.store.db.execute("SELECT key,data FROM events WHERE kind='CREDENTIAL_INTENT'"):
            intent=R.parse(row['data'].encode())
            if intent['binding']==b.metadata() and not rows(d,'CREDENTIAL_RECEIPT',row['key']):
                renew=rows(d,'CREDENTIAL_RENEWAL',g['operation_id'])
                if r['schema']!=2 or intent['action']!='renew-use' or len(renew)!=1 or row['key']!=renew[0]['operation_id'] or renew[0]['scope_id']!=r['scope_id']:raise N.HelperError('ORIGINAL_OPERATION_REQUIRED')
        if self.isolated_session and (self.isolated_session.binding!=b or self.isolated_session.helper_sha256!=r['helper_sha256']):raise N.HelperError('CREDENTIAL_BINDING_MISMATCH')
        return b
    @contextmanager
    def session(self,deadline=None):
        b=self.check();r=self.record
        remaining=10 if deadline is None else min(10,deadline-time.monotonic())
        if remaining<=0:raise N.HelperError('HELPER_DEADLINE_EXPIRED')
        if type(self.isolated_session)is N.SyntheticItemStore:
            with self.isolated_session.session(reference=r['public_reference'],seconds=remaining,worker=True,label='worker-use') as s:yield s
        elif self.isolated_session is not None:
            s=self.isolated_session;original=s.deadline;s.deadline=min(original,time.monotonic()+remaining)
            try:yield s
            finally:s.deadline=original
        else:
            with LocalUseSession(r['helper'],r['helper_sha256'],b,reference=r['public_reference'],domain=self.domain,seconds=remaining) as s:yield s
    def use(self,action,purpose,args,deadline=None):
        self.ensure_lease(deadline=deadline)
        with self.session(deadline) as s:
            key=str(uuid.uuid4());request={'schema':1,'binding':s.binding.identity(),'action':action,'purpose':purpose,'operation_id':key,'arguments':args}
            return s._call('use-credential',purpose,key,{'grant_id':self.record['grant']['operation_id'],'request':request})
    def binding(self):
        self.check();c=self.domain.admission.config['relay'];return {k:c[k] for k in ('relay_id','owner_id','device_id')}
    def authorize_site_before(self,origin,deadline):return self.authorize_site(origin,deadline=deadline)
    def authorize_site(self,origin,*,deadline=None):
        b=self.check()
        if origin!=b.site_origin:raise N.HelperError('CREDENTIAL_BINDING_MISMATCH')
        r=self.use('site-access','site-gate',{'origin':origin},deadline)
        if set(r)!={'private_site_header','origin'} or r['origin']!=origin:raise N.HelperError('HELPER_PROTOCOL_REJECTED')
        return r['private_site_header'] # Private in-memory SiteHTTP channel only.
    def sign_request(self,path,timestamp,nonce,body):
        from .relay_transport import signature_message
        if self.record['schema']==2:
            from .relay_admission import transport_request
            transport_request(self.domain,path,body)
        message=signature_message(path,timestamp,nonce,body)
        # use/session performs the current authority check immediately before
        # entering the child; avoid a second full traversal just to read origin.
        r=self.use('sign-site','device-signing',{'origin':self.record['binding']['site_origin'],'path':path,'timestamp':timestamp,'nonce':nonce,'body':base64.b64encode(body).decode()})
        if r.get('message_sha256')!=R.sha(message):raise N.HelperError('HELPER_PROTOCOL_REJECTED')
        return P.b64(r.get('signature'),64)
    def sign(self,message):raise N.HelperError('BOUND_REQUEST_REQUIRED')
    def close(self):pass # Each real invocation owns and reaps its bounded child.

    def ensure_lease(self,scope_id=None,*,deadline=None):
        """A bounded preparation operation, never a new business approval."""
        if self.record['schema']!=2:return False
        d=self.domain;r=self.record
        from .relay_admission import validate_transport,rows,append
        from .admission import digest
        # Foreground submission may have closed this provider's former owner.
        # Recheck the current authority before dereferencing its journal.
        scope,a,_=validate_transport(d,scope_id or r['scope_id'])
        # Another serial consumer may already have reconciled this scope. Adopt
        # only its exact immutable binding; never select another device/scope.
        latest=[R.parse(x['data'].encode()) for x in d.store.db.execute("SELECT data FROM events WHERE kind='CREDENTIAL_USE_BINDING' ORDER BY seq")]
        latest=[x for x in latest if x.get('scope_id')==r['scope_id'] and x['binding']==r['binding']]
        if latest and latest[-1]!=r:
            candidate=latest[-1]
            if {k:v for k,v in candidate.items() if k!='grant'}!={k:v for k,v in r.items() if k!='grant'}:raise N.HelperError('CREDENTIAL_BINDING_MISMATCH')
            self.record=r=candidate;self.check()
        g=r['grant'];now=P.now_ms()
        # A small scheduling allowance reserves time, not execution authority.
        reserve=min(10000,max(250,scope['lease_ms']//2))
        if now+reserve<g['expires_at']:return False
        from .conversation import _claim
        if d.store.db.in_transaction or _claim.get() is not None:raise N.HelperError('RENEWAL_OUTSIDE_TRANSACTION_REQUIRED')
        from .conversation import not_dispatched
        if any(not not_dispatched(d,x['key']) for x in d.store.db.execute("SELECT key FROM effects WHERE disposition!='COMMITTED'")):raise N.HelperError('UNRESOLVED_EFFECT_RECONCILIATION_REQUIRED')
        authority=a['authority'];renewals=rows(d,'CREDENTIAL_RENEWAL',g['operation_id'])
        if renewals:
            if len(renewals)!=1 or renewals[0]['scope_id']!=scope['scope_id']:raise N.HelperError('OPERATION_CONFLICT')
            operation_id=renewals[0]['operation_id']
        else:
            operation_id=str(uuid.uuid4())
            append(d,'CREDENTIAL_RENEWAL',g['operation_id'],{'scope_id':scope['scope_id'],'operation_id':operation_id})
        args={'authority_id':scope['scope_id'],'previous_grant_id':g['operation_id'],
              'scope_sha256':digest(scope),'authority_sha256':R.sha(R.wire(authority))}
        request={'action':'renew-use','purpose':'device-signing','operation_id':operation_id,'arguments':args}
        intent={'action':'renew-use','purpose':'device-signing','binding':self.check().metadata(),'request_sha256':R.sha(R.wire(request))}
        old=rows(d,'CREDENTIAL_INTENT',operation_id)
        if old and old!=[intent]:raise N.HelperError('OPERATION_CONFLICT')
        # Start the bounded child while current eligibility has no unresolved
        # mutation. The intent is committed before its one native mutation.
        with self.session(deadline) as session:
            if old:
                result=session._call('grant-status','device-signing',operation_id,{})
                if not result['operation_matches'] or result['committed_request_sha256']!=intent['request_sha256']:raise N.HelperError('OUTCOME_UNKNOWN')
            else:
                append(d,'CREDENTIAL_INTENT',operation_id,intent)
                try:result=session._call('renew-use','device-signing',operation_id,args)
                except BaseException:
                    append(d,'CREDENTIAL_UNKNOWN',operation_id,{'state':'OUTCOME_UNKNOWN'});raise
        committed=rows(d,'CREDENTIAL_RECEIPT',operation_id)
        receipt={'status':'RECONCILED' if old else 'USE_RENEWED','operation_id':operation_id,'grant':result['grant']}
        if committed:
            if len(committed)!=1 or committed[0]['operation_id']!=operation_id or committed[0]['grant']!=result['grant']:raise N.HelperError('OPERATION_CONFLICT')
            receipt=committed[0]
        append(d,'CREDENTIAL_RECEIPT',operation_id,receipt)
        updated={**r,'grant':result['grant']};append(d,'CREDENTIAL_USE_BINDING',operation_id,updated)
        self.record=updated
        validate_transport(d,r['scope_id'])
        return True


def factory(domain,*,isolated_session=None,scope_id=None):
    if not domain.admission or not domain.admission.test:
        from .relay_connection import production_guard
        production_guard(domain.admission.config if domain.admission else {},domain)
        if isolated_session is not None:raise N.HelperError('PRODUCTION_INJECTION_REJECTED')
    c=domain.admission.config['relay'];selected=[]
    exact_scope=scope_id or c.get('admission',{}).get('scope_id')
    for row in domain.store.db.execute("SELECT data FROM events WHERE kind='CREDENTIAL_USE_BINDING' ORDER BY seq"):
        r=R.parse(row['data'].encode());b=r['binding']
        if (b['site_id'],b['site_origin'],b['owner_id'],b['device_id'])!=(c['relay_id'],c['site_origin'],c['owner_id'],c['device_id']):continue
        if r.get('scope_id')!=exact_scope:continue
        selected.append(r)
    if not selected:raise N.HelperError('USE_GRANT_REQUIRED')
    return Credentials(domain,selected[-1],isolated_session=isolated_session)


def scope_authority(domain,scope,reference):
    from .relay_admission import require_setup,validate_scope
    from .admission import digest
    from .relay_transport import PATHS
    b=require_setup(domain);validate_scope(domain,scope);P.reference(reference)
    return {'schema':1,'authority_id':scope['scope_id'],'scope_sha256':digest(scope),'envelope_sha256':digest(domain.envelope),
            'admission_sha256':domain.admission.sha,'domain_id':domain.domain_id,'root_sha256':digest(str(domain.tree.root)),
            'job_sha256':digest(scope['job']),'binding':b['binding'],'helper_sha256':b['helper_sha256'],'source_sha256':b['source_sha256'],
            'key_operation_id':scope['key_operation_id'],'gate_operation_id':scope['gate_operation_id'],'public_key':reference['public_key'],
            'lease_ms':scope['lease_ms'],'expires_at':scope['expires_at'],'return_until':scope['return_until'],
            'endpoints':sorted(PATHS),'execution_authority':False}
