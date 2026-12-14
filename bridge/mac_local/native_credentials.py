"""Dedicated macOS helper preparation; public routes are synthetic only.

Anonymous inherited socket IPC is a private use channel, not a secret CLI.
No live backend selector, owner discovery, consent flag or pairing enablement.
"""
import base64
import hashlib
import os
from pathlib import Path
import select
import socket
import stat
import subprocess
import time
import uuid
import tempfile
from contextlib import contextmanager
from .local import Rejected
from . import relay as R, relay_pairing as P
from .relay_provisioning import Binding

MAX_FRAME=32768
PUBLIC_KEY='11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='
PUBLISHED_SEED='nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A='


class HelperError(Rejected):
    def __init__(self,code):self.code=code;super().__init__(code)


def executable(path,expected,deadline=None):
    p=Path(path)
    if not p.is_absolute() or p!=p.resolve() or p.is_symlink():raise HelperError('HELPER_IDENTITY_REJECTED')
    s=p.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_size>8388608 or s.st_uid!=os.getuid() or s.st_nlink!=1 or s.st_mode & 0o022 or not s.st_mode & 0o100:raise HelperError('HELPER_IDENTITY_REJECTED')
    if hashlib.sha256(p.read_bytes()).hexdigest()!=expected:raise HelperError('HELPER_IDENTITY_REJECTED')
    remaining=5 if deadline is None else min(5,deadline-time.monotonic())
    if remaining<=0:raise HelperError('HELPER_DEADLINE_EXPIRED')
    try:r=subprocess.run(['/usr/bin/codesign','--verify','--strict',str(p)],capture_output=True,timeout=remaining)
    except subprocess.TimeoutExpired:raise HelperError('HELPER_DEADLINE_EXPIRED') from None
    if r.returncode:raise HelperError('HELPER_SIGNATURE_REJECTED')
    return p


class SyntheticItemStore:
    """Owned anonymous fixture, only published keys and synthetic item values.

    No path, snapshot getter, live backend selector or credential import exists.
    A serial native child persists its own effects before returning any result.
    Closing the fixture discards it; it is not a credential store or broker.
    """
    def __init__(self,path,sha256,binding):
        binding.check();self.path=Path(path);self.helper_sha256=sha256;self.binding=binding
        self._file=tempfile.TemporaryFile();os.fchmod(self._file.fileno(),0o600)
        self.active=False;self.closed=False;self.children=[];self.observation=None
    @contextmanager
    def session(self,*,reference=None,seconds=10,worker=False,label='setup'):
        if self.closed or self.active:raise HelperError('SYNTHETIC_STORE_UNAVAILABLE')
        self.active=True;s=None;start=time.monotonic()
        row={'phase':label,'worker':worker,'started_mono':start,'budget_seconds':seconds,'started':False,'exited':False}
        self._row=row
        try:
            cls=SyntheticUseSession if worker else SyntheticActionSession
            s=cls(self.path,self.helper_sha256,self.binding,reference=reference,seconds=seconds,_store=self)
            row.update(started=True,pid=s.proc.pid,deadline=s.deadline)
            fault=getattr(self,'next_fault',None)
            if fault is not None:
                self.next_fault=None;s.operation('fault',fault['purpose'],str(uuid.uuid4()),kind=fault['kind'])
            yield s
        finally:
            if s is not None:
                s.close();row.update(exited=s.proc.poll() is not None,exit_code=s.proc.returncode)
                if s.observation is not None:self.observation=s.observation
            row['seconds']=time.monotonic()-start;self.children.append(row);self.active=False
    def close(self):
        if self.active:raise HelperError('SYNTHETIC_STORE_IN_USE')
        if not self.closed:self._file.close();self.closed=True
    def __enter__(self):return self
    def __exit__(self,*args):self.close()


class SyntheticSession:
    """Bounded owned child with memory-only item API. Never accepts real values."""
    route='--synthetic-fd'
    mode='SYNTHETIC_ONLY'
    def __init__(self,path,sha256,binding,*,seconds=10,reference=None,_store=None,_reviewed_context=None):
        binding.check()
        if reference is not None:
            P.reference(reference)
            if any(reference[a]!=binding.identity()[b] for a,b in [('site_id','site_id'),('site_origin','site_origin'),('owner_binding','owner_id'),('agent_id','device_id')]):raise HelperError('CREDENTIAL_BINDING_MISMATCH')
        if type(seconds) not in (int,float) or not 0<seconds<=10:raise HelperError('INVALID_HELPER_DEADLINE')
        if _store is not None and (type(_store)is not SyntheticItemStore or not _store.active or _store.closed or
            type(self) not in (SyntheticActionSession,SyntheticUseSession) or _store.binding!=binding or _store.helper_sha256!=sha256):
            raise HelperError('SYNTHETIC_ADMISSION_REQUIRED')
        if _reviewed_context is not None and self.route not in ('--setup-fd','--use-fd'):raise HelperError('PRODUCTION_INJECTION_REJECTED')
        self.deadline=time.monotonic()+seconds
        from .health import CURRENT
        scope=CURRENT.get()
        if scope:scope.poll();self.deadline=min(self.deadline,scope.deadline)
        p=executable(path,sha256,self.deadline);self.path=p;self.binding=binding;self.proc=None;self.sock=None
        self.helper_sha256=sha256
        self.observation=None;self.closed=False;self._store=_store
        parent,child=socket.socketpair();self.sock=parent
        try:
            # Retain task-context presence without transferring authentication.
            # No inherited token, credential configuration or PATH discovery.
            context={k:os.environ[k] for k in ('MULTICA_TASK_ID','MULTICA_AGENT_ID') if os.environ.get(k)}
            from .scope import task_context
            if task_context():context['AIOS_TASK_CONTEXT_PRESENT']='1'
            inherited=(child.fileno(),) if _store is None else (child.fileno(),_store._file.fileno())
            self.proc=subprocess.Popen([str(p),self.route,str(child.fileno())],pass_fds=inherited,
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=context,cwd='/')
            if _store is not None:_store._row.update(started=True,pid=self.proc.pid,deadline=self.deadline)
            child.close()
            hello={'schema':1,'mode':self.mode,'binding':binding.identity(),'p1_reference':reference}
            if _store is not None:hello['synthetic_state_fd']=_store._file.fileno()
            if _reviewed_context is not None:hello['reviewed_context']=_reviewed_context
            self._send(hello)
            if self._read()!= {'status':'READY','mode':self.mode,'execution_authority':False,'keychain_calls':0}:raise HelperError('HELPER_PROTOCOL_REJECTED')
        except BaseException:
            child.close();self.close();raise
    def _poll(self,write=False):
        if self.closed:raise HelperError('HELPER_CLOSED')
        from .health import CURRENT
        scope=CURRENT.get()
        if scope:scope.poll()
        deadline=min(self.deadline,scope.deadline) if scope else self.deadline
        left=deadline-time.monotonic()
        if left<=0:raise HelperError('HELPER_DEADLINE_EXPIRED')
        r,w,_=select.select([] if write else [self.sock],[self.sock] if write else [],[],min(left,.1))
        return bool(w if write else r)
    def _send(self,value):
        raw=R.wire(value,limit=MAX_FRAME);data=len(raw).to_bytes(4,'big')+raw
        while data:
            if self._poll(True):
                n=self.sock.send(data)
                if n<=0:raise HelperError('HELPER_OUTCOME_UNKNOWN')
                data=data[n:]
    def _bytes(self,count):
        value=b''
        while len(value)<count:
            if self._poll():
                chunk=self.sock.recv(count-len(value))
                if not chunk:raise HelperError('HELPER_OUTCOME_UNKNOWN')
                value+=chunk
        return value
    def _read(self):
        n=int.from_bytes(self._bytes(4),'big')
        if not 0<n<=MAX_FRAME:raise HelperError('HELPER_PROTOCOL_REJECTED')
        return R.parse(self._bytes(n),limit=MAX_FRAME)
    def _call(self,action,purpose,operation_id,arguments):
        self.binding.check();P.uuid4(operation_id)
        try:
            self._send({'schema':1,'binding':self.binding.identity(),'action':action,'purpose':purpose,
                        'operation_id':operation_id,'arguments':arguments})
            value=self._read()
            if type(value)is not dict or value.get('execution_authority') is not False or type(value.get('ok'))is not bool:raise HelperError('HELPER_PROTOCOL_REJECTED')
            # Observations deliberately omit result, inputs and private channel data.
            self.observation={k:value[k] for k in ('item_reads','item_writes','execution_authority')}
            if 'key_generations' in value:self.observation['key_generations']=value['key_generations']
            if not value['ok']:
                codes={'INVALID_INPUT','BINDING_MISMATCH','DENIED','LOCKED_OR_INTERACTION_REQUIRED','UNAVAILABLE','NOT_FOUND','DUPLICATE',
                       'OPERATION_CONFLICT','OUTCOME_UNKNOWN','DEADLINE_EXPIRED','CANCELLED','CHALLENGE_STALE','REMOVED_RECONCILE_REQUIRED',
                       'CONSENT_REQUIRED','CONSENT_EXPIRED','CONSENT_CONSUMED'}
                raise HelperError(value['code'] if value.get('code') in codes else 'HELPER_PROTOCOL_REJECTED')
            return value['result']
        except HelperError:raise
        except Exception:raise HelperError('HELPER_OUTCOME_UNKNOWN') from None
    def operation(self,action,purpose,operation_id,**arguments):
        if action not in ('generate','store','replace','status','remove','reconcile','cancel','fault','public-key','validate-p1'):raise HelperError('PUBLIC_OPERATION_REJECTED')
        return self._call(action,purpose,operation_id,arguments)
    def close(self):
        if self.closed:return
        self.closed=True
        if self.sock:self.sock.close()
        if self.proc:
            try:self.proc.wait(timeout=.5)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:self.proc.wait(timeout=.5)
                except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=1)
            if self._store is not None:self._store._row.update(exited=self.proc.poll() is not None,exit_code=self.proc.returncode)
    def __enter__(self):return self
    def __exit__(self,*args):self.close()


class SyntheticActionSession(SyntheticSession):
    """Actual native consent dispatcher, injected decisions and memory items.

    A receipt is not a bearer approval: the helper must have minted that exact
    receipt in this bounded process for the still-current one-shot plan.
    """
    route='--synthetic-setup-fd'
    def prepare(self,action,purpose,operation_id,*,lifetime_ms=10000,**arguments):
        request={'schema':1,'binding':self.binding.identity(),'action':action,'purpose':purpose,
                 'operation_id':operation_id,'arguments':arguments}
        result=self._call('prepare-action',purpose,operation_id,{'request':request,'lifetime_ms':lifetime_ms})
        from importlib.resources import files
        source=files('bridge.mac_local').joinpath('data/native/CredentialHelper.swift').read_bytes()
        if result['plan']['helper_sha256']!=self.helper_sha256 or result['plan']['source_sha256']!=R.sha(source):raise HelperError('HELPER_IDENTITY_REJECTED')
        return result
    def prepare_external_input(self,action,purpose,operation_id,value,*,previous_operation_id=None):
        from .relay_provisioning import token_bytes
        token_bytes(value,synthetic=type(self)is SyntheticActionSession)
        args={} if previous_operation_id is None else {'previous_operation_id':previous_operation_id}
        request={'schema':1,'binding':self.binding.identity(),'action':action,'purpose':purpose,'operation_id':operation_id,'arguments':args}
        return self._call('prepare-external-input',purpose,operation_id,{'request':request,'lifetime_ms':10000,'value':value})
    def prepare_private(self,action,purpose,operation_id,*,previous_operation_id=None,synthetic_value=None):
        args={} if previous_operation_id is None else {'previous_operation_id':previous_operation_id}
        request={'schema':1,'binding':self.binding.identity(),'action':action,'purpose':purpose,'operation_id':operation_id,'arguments':args}
        outer={'request':request,'lifetime_ms':10000}
        if type(self)is SyntheticActionSession:
            if type(synthetic_value)is not str or not synthetic_value.startswith('SYNTHETIC_ONLY_'):raise HelperError('SYNTHETIC_INPUT_REQUIRED')
            outer['synthetic_value']=synthetic_value
        elif synthetic_value is not None:raise HelperError('PRIVATE_INPUT_REJECTED')
        result=self._call('prepare-private-input',purpose,operation_id,outer)
        from importlib.resources import files
        if result['plan']['helper_sha256']!=self.helper_sha256 or result['plan']['source_sha256']!=R.sha(files('bridge.mac_local').joinpath('data/native/CredentialHelper.swift').read_bytes()):raise HelperError('HELPER_IDENTITY_REJECTED')
        return result
    def consume(self,plan):
        decision='approve' if type(self)is SyntheticActionSession else None
        receipt=self.decide(plan,decision)
        return self.execute(plan,receipt)
    def decide(self,plan,decision):
        return self._call('decide-action',plan['plan']['purpose'],plan['plan']['operation_id'],
                          {'plan_sha256':plan['plan_sha256'],'decision':decision})
    def execute(self,plan,receipt):
        return self._call('execute-action',plan['plan']['purpose'],plan['plan']['operation_id'],{'receipt':receipt})
    def operation(self,action,purpose,operation_id,**arguments):
        # Explicit synthetic decision source; never reachable through a real
        # backend or public approval flag. Used by isolated durable journal tests.
        if action in ('cancel','fault'):return self._call(action,purpose,operation_id,arguments)
        plan=self.prepare(action,purpose,operation_id,**arguments)
        return self.execute(plan,self.decide(plan,'approve'))


class LocalActionSession(SyntheticActionSession):
    """Foreground AppKit decision route; both Python and native gates are shut."""
    route='--setup-fd'
    mode='LOCAL_CONSENT'
    def __init__(self,*args,domain,action_plan=None,**kwargs):
        from .native_setup import live_action_guard
        live_action_guard(domain,action_plan)
        self.domain=domain
        from .relay_admission import helper_context
        super().__init__(*args,_reviewed_context=helper_context(domain,'setup',action_plan),**kwargs)
    def decide(self,plan,decision=None):
        if decision is not None:raise HelperError('CONSENT_REQUIRED')
        return self._call('decide-action',plan['plan']['purpose'],plan['plan']['operation_id'],{'plan_sha256':plan['plan_sha256']})
    def consume(self,plan):
        receipt=self.decide(plan)
        self.domain.check();self.domain.require_writer()
        with self.domain.store.db:self.domain.store.event('CREDENTIAL_CONSENT',plan['plan']['operation_id'],{'plan':plan,'receipt':receipt})
        return self.execute(plan,receipt)
    def operation(self,action,purpose,operation_id,**arguments):
        from .native_setup import live_action_guard
        live_action_guard(self.domain)
        plan=self.prepare(action,purpose,operation_id,**arguments)
        receipt=self.decide(plan)
        self.domain.check();self.domain.require_writer()
        with self.domain.store.db:
            self.domain.store.event('CREDENTIAL_CONSENT',operation_id,{'plan':plan,'receipt':receipt})
        return self.execute(plan,receipt)


class PreparedCredentials:
    """Existing Connection/P1 provider over private IPC, TEST_ONLY admission.

    The private header is consumed in process by SiteHTTP only. Device keys
    never cross the socket. No public method returns raw private key material.
    """
    def __init__(self,domain,session):
        self.domain=domain;self.session=session;self.check()
    def check(self):
        d=self.domain;d.check();d.require_writer()
        if d.mode!='TEST_ONLY' or not d.admission or not d.admission.test or type(self.session)is not SyntheticSession:raise HelperError('SYNTHETIC_ADMISSION_REQUIRED')
        c=d.admission.config['relay'];b=self.session.binding
        if (b.site_id,b.site_origin,b.owner_id,b.device_id)!=(c['relay_id'],c['site_origin'],c['owner_id'],c['device_id']):raise HelperError('CREDENTIAL_BINDING_MISMATCH')
        b.check()
    def binding(self):
        self.check();c=self.domain.admission.config['relay'];return {k:c[k] for k in ('relay_id','owner_id','device_id')}
    def authorize_site(self,origin):
        self.check()
        if origin!=self.session.binding.site_origin:raise HelperError('CREDENTIAL_BINDING_MISMATCH')
        value=self.session._call('site-access','site-gate',str(uuid.uuid4()),{'origin':origin})
        if set(value)!={'private_site_header','origin'} or value['origin']!=origin:raise HelperError('HELPER_PROTOCOL_REJECTED')
        return value['private_site_header']
    def sign_request(self,path,timestamp,nonce,body):
        self.check()
        from .relay_transport import signature_message
        message=signature_message(path,timestamp,nonce,body)
        result=self.session._call('sign-site','device-signing',str(uuid.uuid4()),{
            'origin':self.session.binding.site_origin,'path':path,'timestamp':timestamp,'nonce':nonce,'body':base64.b64encode(body).decode()})
        if result.get('message_sha256')!=R.sha(message):raise HelperError('HELPER_PROTOCOL_REJECTED')
        return P.b64(result.get('signature'),64)
    def sign(self,message):raise HelperError('BOUND_REQUEST_REQUIRED')
    def sign_bound(self,ref,message):
        self.check();prefix=b'relay-pairing-v1\n'
        if not message.startswith(prefix):raise HelperError('P1_INVALID_INPUT')
        c=P.parse(message[len(prefix):]);at=P.now_ms()
        if P.challenge(c,ref,at=at)!=message:raise HelperError('P1_INVALID_INPUT')
        result=self.session._call('sign-p1','device-signing',str(uuid.uuid4()),{'reference':ref,'challenge':c,'at':at})
        if result.get('message_sha256')!=R.sha(message):raise HelperError('HELPER_PROTOCOL_REJECTED')
        return P.b64(result.get('signature'),64)


class SyntheticUseSession(SyntheticSession):
    """Same no-dialog worker dispatcher as LocalUseSession, fake items only."""
    route='--synthetic-use-fd'


class MutationJournal:
    """Metadata-only intents/receipts in the existing exclusive-writer store.

    An unknown item mutation blocks new IDs and repeat mutation calls. Exact
    read-for-reconciliation is necessary; absence never resolves a lost delete.
    Secret bytes are not recorded. A request commitment detects changed replay;
    the protected item also binds the actual value + operation ID.
    """
    def __init__(self,domain,session):self.domain=domain;self.session=session;self.check()
    def check(self):
        self.domain.check();self.domain.require_writer()
        if type(self.session)is LocalActionSession:
            from .native_setup import live_action_guard
            live_action_guard(self.domain)
        elif self.domain.mode!='TEST_ONLY' or not self.domain.admission.test:raise HelperError('SYNTHETIC_ADMISSION_REQUIRED')
    def rows(self,kind,key):
        from .conversation import rows
        return rows(self.domain,kind,key)
    def apply(self,action,purpose,operation_id,**arguments):
        self.check();P.uuid4(operation_id)
        if action not in ('generate','store','replace','remove'):raise HelperError('INVALID_OPERATION')
        binding=self.session.binding.metadata();intent={'action':action,'purpose':purpose,'binding':binding,'previous_operation_id':arguments.get('previous_operation_id'),
            'request_sha256':R.sha(R.wire({'action':action,'purpose':purpose,'operation_id':operation_id,'arguments':arguments},limit=MAX_FRAME))}
        old=self.rows('CREDENTIAL_INTENT',operation_id)
        if old:
            if old[0]!=intent:raise HelperError('OPERATION_CONFLICT')
            # Reconcile first; never replay a mutation just because the process
            # restarted or a result was lost after commit.
            return self.reconcile(operation_id)
        for row in self.domain.store.db.execute("SELECT key,data FROM events WHERE kind='CREDENTIAL_INTENT'"):
            previous=R.parse(row['data'].encode())
            if previous['binding']==binding and previous['purpose']==purpose and not self.rows('CREDENTIAL_RECEIPT',row['key']):raise HelperError('ORIGINAL_OPERATION_REQUIRED')
        with self.domain.store.db:self.domain.store.event('CREDENTIAL_INTENT',operation_id,intent)
        try:result=self.session.operation(action,purpose,operation_id,**arguments)
        except BaseException:
            with self.domain.store.db:self.domain.store.event('CREDENTIAL_UNKNOWN',operation_id,{'state':'OUTCOME_UNKNOWN'})
            raise
        with self.domain.store.db:self.domain.store.event('CREDENTIAL_RECEIPT',operation_id,result)
        return result
    def apply_prepared(self,prepared):
        self.check();plan=prepared['plan'];operation_id=P.uuid4(plan['operation_id'])
        intent={'action':plan['action'],'purpose':plan['purpose'],'binding':self.session.binding.metadata(),
                'request_sha256':plan['request_sha256'],'native_plan':prepared}
        old=self.rows('CREDENTIAL_INTENT',operation_id)
        if old:
            if any(old[0][k]!=intent[k] for k in ('action','purpose','binding','request_sha256')):raise HelperError('OPERATION_CONFLICT')
            return self.reconcile(operation_id)
        for row in self.domain.store.db.execute("SELECT key,data FROM events WHERE kind='CREDENTIAL_INTENT'"):
            previous=R.parse(row['data'].encode())
            if previous['binding']==intent['binding'] and previous['purpose']==intent['purpose'] and not self.rows('CREDENTIAL_RECEIPT',row['key']):raise HelperError('ORIGINAL_OPERATION_REQUIRED')
        with self.domain.store.db:self.domain.store.event('CREDENTIAL_INTENT',operation_id,intent)
        try:result=self.session.consume(prepared)
        except BaseException as error:
            # Native classified pre-effect rejections remain terminal evidence;
            # a Python timeout/child loss or unclassified exception is unknown.
            known={'DENIED','LOCKED_OR_INTERACTION_REQUIRED','UNAVAILABLE','CANCELLED','CONSENT_EXPIRED','CONSENT_REQUIRED','DEADLINE_EXPIRED',
                   'INVALID_INPUT','BINDING_MISMATCH','OPERATION_CONFLICT','DUPLICATE','NOT_FOUND'}
            with self.domain.store.db:
                if type(error)is HelperError and error.code in known:
                    self.domain.store.event('CREDENTIAL_RECEIPT',operation_id,{'status':'REJECTED_NO_EFFECT','operation_id':operation_id,'code':error.code})
                else:self.domain.store.event('CREDENTIAL_UNKNOWN',operation_id,{'state':'OUTCOME_UNKNOWN'})
            raise
        with self.domain.store.db:self.domain.store.event('CREDENTIAL_RECEIPT',operation_id,result)
        return result
    def reconcile(self,operation_id):
        self.check();P.uuid4(operation_id);old=self.rows('CREDENTIAL_INTENT',operation_id)
        if not old:raise HelperError('ORIGINAL_OPERATION_REQUIRED')
        receipt=self.rows('CREDENTIAL_RECEIPT',operation_id)
        if receipt:return receipt[-1]
        intent=old[0]
        if intent['binding']!=self.session.binding.metadata():raise HelperError('CREDENTIAL_BINDING_MISMATCH')
        result=self.session.operation({'grant-use':'grant-status','grant-scope':'grant-status','renew-use':'grant-status','revoke-use':'revoke-status'}.get(intent['action'],'reconcile'),intent['purpose'],operation_id)
        # NOT_FOUND is not proof that an earlier removal committed. It remains
        # an unresolved original operation; removal cannot reactivate anything.
        if not result['operation_matches'] or intent['action']=='remove':raise HelperError('OUTCOME_UNKNOWN')
        if result['committed_request_sha256']!=intent['request_sha256']:raise HelperError('OPERATION_CONFLICT')
        value={'status':'RECONCILED','operation_id':operation_id}
        if intent['action'] in ('grant-use','grant-scope','renew-use'):
            value['grant']=result['grant'];value['authority']=result.get('authority')
        if intent['action']=='revoke-use':value['status']='USE_REVOKED'
        with self.domain.store.db:self.domain.store.event('CREDENTIAL_RECEIPT',operation_id,value)
        return value


def synthetic_check(path,sha256):
    """Metadata-only installed command; fixed test key and in-memory item API."""
    from .relay_provisioning import synthetic_binding
    with SyntheticSession(path,sha256,synthetic_binding()) as session:
        key_id=str(uuid.uuid4());gate_id=str(uuid.uuid4())
        session.operation('store','device-signing',key_id,value=PUBLISHED_SEED)
        session.operation('store','site-gate',gate_id,value='SYNTHETIC_ONLY_HELPER_CHECK')
        public=session.operation('public-key','device-signing',str(uuid.uuid4()))
        if public['public_key']!=PUBLIC_KEY:raise HelperError('HELPER_PROTOCOL_REJECTED')
        session.operation('remove','site-gate',str(uuid.uuid4()),previous_operation_id=gate_id)
        session.operation('remove','device-signing',str(uuid.uuid4()),previous_operation_id=key_id)
        return {'schema':1,'mode':'SYNTHETIC_ONLY','backend':'MEMORY_ITEM_API','native_helper':True,
                'public_key':public['public_key'],'fingerprint':public['fingerprint'],
                'item_writes':session.observation['item_writes'],'keychain_calls':0,'network_calls':0,
                'execution_authority':False,'pairing':False,'live_integration':'NOT_RUN'}


def build_helper(output):
    """Build a separate local Mac artifact from installed source, no activation."""
    import json
    import platform
    from importlib.resources import files
    if platform.system()!='Darwin':raise HelperError('MACOS_HELPER_REQUIRED')
    output=Path(output)
    if not output.is_absolute() or output.exists() or output.parent!=output.parent.resolve():raise HelperError('NEW_ABSOLUTE_BUILD_DIRECTORY_REQUIRED')
    source=Path(str(files('bridge.mac_local').joinpath('data/native/CredentialHelper.swift')))
    output.mkdir(mode=0o700);binary=output/'aios-credential-helper'
    compiled=output/'CredentialHelper.swift'
    import sys
    from .installation import entry_path
    pins={'BUILD_SOURCE_SHA256':hashlib.sha256(source.read_bytes()).hexdigest(),
          'BUILD_CONTROLLER_PYTHON':str(Path(sys.executable).resolve()),'BUILD_CONTROLLER_ENTRY':str(entry_path()),
          'BUILD_CONTROLLER_MANIFEST':str(Path(__file__).parent/'package-files.json')}
    for k in ('PYTHON','ENTRY','MANIFEST'):pins['BUILD_CONTROLLER_'+k+'_SHA']=hashlib.sha256(Path(pins['BUILD_CONTROLLER_'+k]).read_bytes()).hexdigest()
    text=source.read_text()
    for k,v in pins.items():text=text.replace('"'+k+'"',json.dumps(v))
    compiled.write_text(text)
    records=[]
    commands=[['/usr/bin/xcrun','swiftc','-Onone','-module-cache-path',str(output/'compiler-cache'),str(compiled),'-o',str(binary)],
              ['/usr/bin/codesign','--force','--sign','-','--identifier','org.ai-engineering-os.credential-helper.v1',str(binary)],
              ['/usr/bin/codesign','--verify','--strict',str(binary)],
              ['/usr/bin/codesign','--display','--verbose=4','--requirements','-',str(binary)],
              ['/usr/bin/xcrun','vtool','-show-build',str(binary)],
              ['/usr/bin/file',str(binary)]]
    for command in commands:
        p=subprocess.run(command,capture_output=True,text=True,cwd='/',env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin'},timeout=120)
        records.append({'command':command,'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr})
        (output/'build-receipts.json').write_text(json.dumps(records,indent=2)+'\n')
        if p.returncode:raise HelperError('HELPER_BUILD_FAILED')
    binary.chmod(0o700)
    metadata={'schema':1,'version':'1.2.0.dev1','platform':platform.system(),'architecture':platform.machine(),
              'helper':binary.name,'helper_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
              'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),
              'signature':'AD_HOC_DEVELOPMENT','live_integration':False,'keychain_calls':0}
    import re
    info=next(r['stdout'] for r in records if 'vtool' in r['command'])
    minimum=re.search(r'\bminos\s+(\S+)',info)
    if not minimum:raise HelperError('HELPER_PLATFORM_METADATA_REQUIRED')
    metadata['minimum_macos']=minimum[1]
    (output/'helper-manifest.json').write_text(json.dumps(metadata,indent=2)+'\n')
    return metadata
