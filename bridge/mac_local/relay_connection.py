"""Concrete Site HTTPS/core composition with phased evidence-based admission.

No credential discovery, secret persistence, new queue, listener or account switch.
Tests must own a TEST_ONLY admission. Production has no injection or enable switch.
"""
import base64
import copy
import time
import uuid
from .local import Rejected
from .admission import digest
from . import relay as R
from .relay_transport import CallbackTransport, PATHS, url

SITE_GATE_HEADER='OAI-Sites-Authorization'
SITE_GATE_LIMIT=2048


def gate_reflected(body,gate,limit):
    # Fail closed on echoed credentials before response data reaches the journal
    # or a callback envelope. Do not rewrite signed/immutable response content.
    token=gate[7:]
    if token.encode() in body or SITE_GATE_HEADER.lower().encode() in body.lower():return True
    try:value=R.parse(body,limit=limit)
    except Rejected:return False  # The adapter still rejects malformed responses.
    def contains(v,depth=0):
        if depth>32:return True
        if isinstance(v,str):return token in v or SITE_GATE_HEADER.lower() in v.lower()
        if isinstance(v,dict):
            for k,x in v.items():
                if contains(k,depth+1) or contains(x,depth+1):return True
                if k=='body' and isinstance(x,str):
                    try:nested=R.parse(x.encode(),limit=262144)
                    except Rejected:continue
                    if contains(nested,depth+1):return True
            return False
        if isinstance(v,list):return any(contains(x,depth+1) for x in v)
        return False
    return contains(value)


class UnavailableCredentials:
    """Explicit unavailable dependency for negative fixtures.

    Connection's default uses native_runtime.factory. Live construction still
    stops at production admission before credential access.
    """
    def binding(self):raise Rejected('CREDENTIAL_PROVIDER_UNAVAILABLE')
    def authorize_site(self,origin):raise Rejected('PRIVATE_SITE_GATE_PROVIDER_UNAVAILABLE')
    def sign(self,message):raise Rejected('CREDENTIAL_PROVIDER_UNAVAILABLE')


def production_guard(config,domain=None,*,stage="worker"):
    # Run before admission/profile/credential access or network construction.
    from .scope import task_context
    if task_context():raise Rejected('Task context cannot operate relay')
    value=R.validate_config(config.get('relay'))
    if value is None or not value['enabled']:raise Rejected('PAIRING_DISABLED: reviewed live authorization unavailable')
    if value['schema']!=2:raise Rejected('RELAY_SETUP_ADMISSION_REQUIRED')
    if domain is not None:
        from .relay_admission import validate_worker,require_setup
        if stage=='worker':
            from .relay_admission import validate_transport
            validate_transport(domain)
        else:require_setup(domain)


class SiteHTTP:
    """Exact fixed Site API requests through the callback's pinned HTTPS engine."""
    def __init__(self,connection,*,boundary=None):
        if type(connection)is not Connection:raise Rejected('Owned relay composition required')
        connection.check();self.connection=connection
        self.synthetic=connection.domain.admission.test
        self.device_id=connection.config['device_id'];self.origin=connection.config['site_origin']
        self.host,_=url(self.origin+'/',[self.origin])
        self.transport=CallbackTransport(connection.domain,boundary=boundary)
    def post(self,path,headers,body,*,timeout,response_limit):
        self.connection.check()
        if self.connection.config.get('schema')==2:
            from .relay_admission import transport_request
            transport_request(self.connection.domain,path,body)
        configured=self.connection.config
        host,_=url(configured['site_origin']+'/',[configured['site_origin']])
        if self.origin!=configured['site_origin'] or self.host!=host or self.device_id!=configured['device_id'] or self.transport.domain is not self.connection.domain:
            raise Rejected('Site transport binding changed')
        if path not in PATHS:raise Rejected('Unspecified Site endpoint')
        expected=1048576 if path in ('/api/agent/v1/claim','/api/agent/v1/deliveries/claim') else 16384
        if response_limit!=expected or type(response_limit)is not int:raise Rejected('Exact endpoint response limit required')
        if type(timeout) not in (int,float) or not 0<timeout<=10:raise Rejected('Finite Site deadline required')
        if not isinstance(body,bytes) or len(body)>16000:raise Rejected('Site request limit')
        required={'content-type','x-relay-agent-id','x-relay-timestamp','x-relay-nonce','x-relay-signature'}
        if type(headers)is not dict or set(headers)!=required:raise Rejected('Exact Site signing headers required')
        for value in headers.values():
            if not isinstance(value,str) or not value.isascii() or len(value)>2048 or any(ord(c)<32 or ord(c)==127 for c in value):raise Rejected('Invalid Site signing header')
        if headers['content-type']!='application/json' or headers['x-relay-agent-id']!=self.device_id:raise Rejected('Site device/header binding differs')
        if not headers['x-relay-timestamp'].isdigit() or len(headers['x-relay-timestamp'])>16:raise Rejected('Invalid Site timestamp')
        try:
            if str(uuid.UUID(headers['x-relay-nonce']))!=headers['x-relay-nonce']:raise ValueError()
            if len(base64.b64decode(headers['x-relay-signature'],validate=True))!=64:raise ValueError()
        except ValueError:raise Rejected('Invalid Site signing format') from None
        deadline=time.monotonic()+timeout
        from .health import CURRENT
        scope=CURRENT.get()
        if scope:scope.poll();deadline=min(deadline,scope.deadline)
        # Only the origin-bound provider can add the gate; caller headers stay exact.
        gate=self.connection.private_access(self.origin,deadline=deadline)
        self.connection.check()
        result=self.transport.exchange(self.host,path,{**headers,SITE_GATE_HEADER:gate},body,deadline=deadline,response_limit=expected)
        self.connection.check()
        if result['status'] is None:
            # Never include raw TLS/server/credential diagnostics in durable errors.
            raise TimeoutError('SITE_'+result['disposition']+':'+result['error'])
        if gate_reflected(result['body'],gate,expected):raise Rejected('SITE_RESPONSE_CREDENTIAL_REFLECTION')
        return result['status'],result['body']


class Connection:
    """One composition attached to the existing writer; no owned worker thread."""
    def __init__(self,domain,workflow,*,credentials=None,boundary=None,member=None,clock=None,wall=None):
        permit=domain.admission
        if not permit.test:
            production_guard(permit.config,domain)
            if any(x is not None for x in (credentials,boundary,member,clock,wall)):raise Rejected('Production cannot inject relay dependencies')
        domain.check();domain.require_writer()
        self.domain=domain;self.workflow=workflow
        self.config=copy.deepcopy(R.validate_config(permit.config.get('relay')))
        if self.config is None or 'site_origin' not in self.config:raise Rejected('Reviewed Site origin missing')
        self.binding=digest(self.config);self.admission_sha=permit.sha
        self.envelope=copy.deepcopy(domain.envelope)
        from .native_runtime import factory
        self.credentials=credentials if credentials is not None else factory(domain)
        self.member=member;self.clock=clock or time.monotonic;self.wall=wall or time.time
        self.session=None;self.runner=None;self.check()
        # Secure signing identity is checked independently of owner/admission authority.
        self.credential_binding()
        from .relay_site import SiteAdapter
        from .relay_session import SiteSession
        self.http=SiteHTTP(self,boundary=boundary)
        adapter=SiteAdapter(permit.config,domain=domain,http=self.http,signer=self.sign,
                            clock=self.wall,nonce=lambda:str(uuid.uuid4()),connection=self)
        self.session=SiteSession(domain,workflow,self.config,adapter,
                                 transport=CallbackTransport(domain,boundary=boundary),clock=self.clock,wall=self.wall)
        self.session.member_client=member
        self.session.connection=self
    def check(self):
        d=self.domain
        if not d.admission.test:production_guard(d.admission.config,d)
        elif d.admission.config.get('relay',{}).get('schema')==2:
            from .relay_admission import validate_transport
            validate_transport(d)
        else:
            from .conversation import active_guard
            active_guard(d)
        if d.admission.sha!=self.admission_sha or d.envelope!=self.envelope:raise Rejected('Relay admission/instance changed')
        if digest(d.admission.config.get('relay'))!=self.binding or digest(self.config)!=self.binding:raise Rejected('Reviewed relay configuration changed')
    def credential_binding(self):
        self.check()
        try:value=self.credentials.binding()
        except Exception:raise Rejected('CREDENTIAL_PROVIDER_UNAVAILABLE') from None
        expected={k:self.config[k] for k in ('relay_id','owner_id','device_id')}
        if value!=expected:raise Rejected('Signing identity differs from reviewed owner/device')
    def private_access(self,origin,*,deadline=None):
        self.credential_binding()
        if origin!=self.config['site_origin']:raise Rejected('Site gate origin differs from admission')
        try:
            bounded=getattr(self.credentials,'authorize_site_before',None)
            result=bounded(origin,deadline) if bounded else self.credentials.authorize_site(origin)
        except Exception:raise Rejected('PRIVATE_SITE_ACCESS_UNAVAILABLE') from None
        # Exact scheme; only visible non-whitespace HTTP value bytes are required.
        # No undocumented base64/JWT/opaque-token alphabet or minimum is invented.
        if type(result)is not str or not 7<len(result)<=SITE_GATE_LIMIT or not result.startswith('Bearer ') or any(not 33<=ord(c)<=126 for c in result[7:]):
            raise Rejected('INVALID_PRIVATE_SITE_GATE_REPRESENTATION')
        self.check()
        return result
    def sign(self,message):
        self.credential_binding()
        try:result=self.credentials.sign(message)
        except Exception:raise Rejected('CREDENTIAL_SIGNING_UNAVAILABLE') from None
        if not isinstance(result,bytes) or len(result)!=64:raise Rejected('Exact Ed25519 signature required')
        return result
    def sign_request(self,path,timestamp,nonce,body):
        self.credential_binding()
        if hasattr(self.credentials,'sign_request'):
            try:result=self.credentials.sign_request(path,timestamp,nonce,body)
            except Exception:raise Rejected('CREDENTIAL_SIGNING_UNAVAILABLE') from None
            if not isinstance(result,bytes) or len(result)!=64:raise Rejected('Exact Ed25519 signature required')
            self.check();return result
        from .relay_transport import signature_message
        return self.sign(signature_message(path,timestamp,nonce,body))
    def cycle(self):
        self.check()
        if self.runner is None:
            from .runner import Runner
            self.runner=Runner(self.domain,self.workflow)
        return self.runner.tick()
    def prepare_unit(self):
        """Yield after a protected renewal, before transport or core effects."""
        self.check()
        from .native_runtime import Credentials
        if type(self.credentials)is not Credentials:return False
        from .health import CURRENT
        scope=CURRENT.get()
        from .native_credentials import HelperError
        try:return self.credentials.ensure_lease(deadline=scope.deadline if scope else None)
        except HelperError as error:
            if error.code!='UNRESOLVED_EFFECT_RECONCILIATION_REQUIRED':raise
            if self.reconcile_publication():return True # Yield before renewal/effects.
            raise
    def reconcile_publication(self):
        """One exact imported publication readback, with no Site/key mutation."""
        from .conversation import effect_link,load_bound,check_head
        from .relay_admission import get_scope,check_job
        self.check();approved=get_scope(self.domain)
        for row in self.domain.store.db.execute("SELECT key,kind FROM effects WHERE disposition='OUTCOME_UNKNOWN' ORDER BY key"):
            if row['kind'] not in ('create','assign'):continue
            request_id=row['key'].rsplit(':',1)[0];link=effect_link(self.domain,row['key'])
            if not link:continue
            sid=link['submission_id']
            if not self.domain.store.db.execute("SELECT 1 FROM events WHERE kind='RELAY_SITE_IMPORT' AND key=?",(sid,)).fetchone():continue
            imported=self.session.site_import(sid)['job']
            if imported!=approved['job']:continue
            check_job(self.domain,imported)
            c,e,_=load_bound(self.domain,sid);check_head(c,e);self.session.validate(c,e)
            if e['request_id']!=request_id:raise Rejected('Publication reconciliation binding differs')
            self.session.w.reconcile_publication_effect(request_id,row['kind'])
            self.check();check_head(c,e)
            return True
        return False
    def close(self):
        if self.session:self.session.close()


def attach(domain,workflow,*,runner=None,**isolated):
    """Used by the existing Runner; default disabled config does no credential I/O."""
    value=domain.admission.config.get('relay')
    if not isolated and (value is None or value.get('enabled') is False):return None
    if not isolated and value.get('schema')==2:
        from .conversation import rows
        if not rows(domain,'RELAY_WORKER',value['admission']['scope_id']):return None
    if getattr(domain,'relay_session',None) is not None:raise Rejected('One relay composition per writer')
    connection=Connection(domain,workflow,**isolated)
    connection.runner=runner
    return connection


def cycle(config_path):
    """Installed bounded cycle, using the same admitted runtime/Runner path."""
    from .scope import task_context
    if task_context():raise Rejected('Task context cannot operate relay')
    from .local import strict_json
    from .conversation import read_file
    config=strict_json(read_file(config_path)) if config_path else {}
    production_guard(config)
    from .lifecycle import open_runtime
    domain,runner=open_runtime(config_path,create=False)
    try:
        if getattr(domain,'relay_session',None) is None:raise Rejected('Admitted relay composition unavailable')
        return runner.tick()
    finally:domain.close()
