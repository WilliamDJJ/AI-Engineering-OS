"""Bounded synthetic provisioning preparation. No live provisioning entry.

The public helper uses MemoryKeychain exclusively. No Site tool, network,
credential discovery, native Keychain call or signing-key implementation exists
in that route. NativeBackend is a separately consent-gated prepared component.
"""
from dataclasses import dataclass
import hashlib
import json
import os
import re
import select
import sys
import termios
import time
import tty
from urllib.parse import urlsplit

SERVICE='org.ai-engineering-os.relay.site-gate.v1'
MAX_INPUT=8192
INPUT_SECONDS=10
TOKEN_BYTES=2041  # Existing 2048-byte Site header ceiling, less "Bearer ".
SYNTHETIC_PREFIX='SYNTHETIC_ONLY_'


class ProvisioningError(Exception):
    def __init__(self,code):
        self.code=code
        super().__init__(code)


def fail(code):raise ProvisioningError(code) from None


@dataclass(frozen=True)
class Binding:
    uid: int
    site_id: str
    site_origin: str
    owner_id: str
    device_id: str

    def check(self):
        if type(self.uid)is not int or self.uid!=os.getuid() or self.uid!=os.geteuid():fail('SAME_USER_REQUIRED')
        for name in ('site_id','owner_id','device_id'):
            value=getattr(self,name)
            if type(value)is not str or re.fullmatch(r'[A-Za-z0-9_-]{1,128}',value) is None:fail('INVALID_BINDING')
        if type(self.site_origin)is not str or len(self.site_origin)>253:fail('INVALID_BINDING')
        try:p=urlsplit(self.site_origin)
        except ValueError:fail('INVALID_BINDING')
        if (p.scheme!='https' or not p.hostname or p.netloc!=p.hostname or p.path or p.query or p.fragment
                or re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*',p.hostname) is None):fail('INVALID_BINDING')

    def identity(self):
        self.check()
        return {'uid':self.uid,'site_id':self.site_id,'site_origin':self.site_origin,
                'owner_id':self.owner_id,'device_id':self.device_id}

    def metadata(self):
        value=self.identity()
        account='v1:'+hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return {**value,'service':SERVICE,'account':account}


def synthetic_binding():
    return Binding(os.getuid(),'synthetic-site','https://synthetic.example.test','synthetic-owner','synthetic-device')


def token_bytes(value,*,synthetic=False):
    if (type(value)is not str or not 0<len(value)<=TOKEN_BYTES
            or any(not 33<=ord(c)<=126 for c in value)):fail('INVALID_TOKEN')
    if synthetic and not value.startswith(SYNTHETIC_PREFIX):fail('SYNTHETIC_INPUT_REQUIRED')
    return value.encode('ascii')


def parse_sites_result(value,binding):
    """The documented get_site projection, not owner identity or consent."""
    binding.check()
    if type(value)is not dict or set(value)!={'id','status','current_live_url','expected_url','siwc_bypass_bearer_token'}:fail('SITES_RESULT_UNAVAILABLE')
    if (value['id']!=binding.site_id or value['current_live_url']!=binding.site_origin or value['status']!='active'
            or value['expected_url'] not in (None,binding.site_origin)):fail('SITES_BINDING_MISMATCH')
    return token_bytes(value['siwc_bypass_bearer_token'])


class ExternalInput:
    """Private one-consumer memory value; no repr/export or live backend selector."""
    def __init__(self,raw,binding,operation_id,plan_sha256,channel):
        from . import relay as R
        v=R.parse(raw,limit=MAX_INPUT)
        if type(v)is not dict or set(v)!={'schema','operation_id','plan_sha256','channel','source'}:fail('INVALID_INPUT')
        if type(v['schema'])is not int or v['schema']!=1 or (v['operation_id'],v['plan_sha256'],v['channel'])!=(operation_id,plan_sha256,channel):fail('BINDING_MISMATCH')
        self._value=parse_sites_result(v['source'],binding).decode('ascii')
        self.binding=binding;self.operation_id=operation_id;self.used=False
    def __repr__(self):return '<ExternalInput private>'
    def consume(self,value):
        if self.used or value['binding']!=self.binding.identity() or value['operation_id']!=self.operation_id or value['action'] not in ('store','replace') or value['purpose']!='site-gate':fail('PRIVATE_INPUT_REJECTED')
        self.used=True;return self._value


def receive_ingress(saved,consumer,*,fd=0,output=None):
    """Shared real framed receiver. Consumer owns admission, consent and writer."""
    import uuid
    from . import relay as R,native_setup as S
    output=output or sys.stdout;prior=None
    value=S.plan_input(saved)
    if S.plan(value)!=saved or value['action'] not in ('store','replace') or value['purpose']!='site-gate':fail('INVALID_INPUT')
    binding=Binding(**value['binding']);binding.check();channel=str(uuid.uuid4());plan_sha=R.sha(R.wire(saved,limit=16384)+b'\n')
    def emit(v):output.write(json.dumps(v,sort_keys=True)+'\n');output.flush()
    try:
        if os.isatty(fd):
            prior=termios.tcgetattr(fd);tty.setraw(fd,termios.TCSAFLUSH)
            if termios.tcgetattr(fd)[3] & (termios.ECHO|termios.ECHONL):fail('NO_ECHO_UNAVAILABLE')
        emit({'schema':1,'status':'READY','operation_id':value['operation_id'],'plan_sha256':plan_sha,'channel':channel,
              'input_mode':'RAW_TTY_NO_ECHO' if prior else 'PIPE','max_bytes':MAX_INPUT,'deadline_seconds':INPUT_SECONDS})
        raw=read_frame(fd,time.monotonic()+INPUT_SECONDS)
        private=ExternalInput(raw,binding,value['operation_id'],plan_sha,channel)
        result=consumer(private)
        emit({'schema':1,'status':'INGRESS_COMMITTED','operation_id':value['operation_id'],'execution_authority':False,
              'receipt_sha256':R.sha(R.wire(result,limit=32768))})
        return 0
    except Exception:
        # Never serialize raw input, framework diagnostics, exceptions or secrets.
        emit({'schema':1,'status':'ORIGINAL_OPERATION_RECONCILIATION_REQUIRED','operation_id':value['operation_id'],'execution_authority':False})
        return 2
    finally:
        if prior is not None:termios.tcsetattr(fd,termios.TCSAFLUSH,prior)


def parse_fake_sites_result(value,binding):
    """Our explicit fixture schema, not a claim about a live Sites response."""
    if type(value)is not dict or set(value)!={'kind','site_id','site_origin','token'}:fail('INVALID_SYNTHETIC_RESULT')
    if value['kind']!='SYNTHETIC_SITES_RESULT':fail('SYNTHETIC_INPUT_REQUIRED')
    if value['site_id']!=binding.site_id or value['site_origin']!=binding.site_origin:fail('BINDING_MISMATCH')
    return token_bytes(value['token'],synthetic=True)


def parse_input(raw,binding):
    binding.check()
    if type(raw)is not bytes or not 0<len(raw)<=MAX_INPUT:fail('INPUT_SIZE')
    def pairs(items):
        result={}
        for k,v in items:
            if k in result:fail('INVALID_INPUT')
            result[k]=v
        return result
    try:value=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:fail('INVALID_INPUT'))
    except (ValueError,UnicodeError,RecursionError):fail('INVALID_INPUT')
    if type(value)is not dict or set(value)!={'schema','operation','binding','source'}:fail('INVALID_INPUT')
    if type(value['schema'])is not int or value['schema']!=1:fail('INVALID_INPUT')
    # JSON bool compares equal to integer 1; exact serialized types matter here.
    if type(value['binding'])is not dict or type(value['binding'].get('uid'))is not int or value['binding']!=binding.metadata():fail('BINDING_MISMATCH')
    operation=value['operation']
    if type(operation)is not str or operation not in ('store','replace','status','remove'):fail('INVALID_OPERATION')
    secret=parse_fake_sites_result(value['source'],binding) if operation in ('store','replace') else None
    if operation in ('status','remove') and value['source'] is not None:fail('INVALID_INPUT')
    return operation,secret


class MemoryKeychain:
    """Explicit in-memory fixture. No filesystem or native fallback."""
    def __init__(self):self._items={};self.calls=0
    def apply(self,binding,operation,secret):
        binding.check();self.calls+=1;key=tuple(sorted(binding.metadata().items()))
        if operation=='store':
            if key in self._items:return 'DUPLICATE'
            self._items[key]=secret;return 'STORED'
        if operation=='replace':
            if key not in self._items:return 'NOT_FOUND'
            self._items[key]=secret;return 'REPLACED'
        if operation=='status':return 'PRESENT' if key in self._items else 'NOT_FOUND'
        if operation=='remove':
            if key not in self._items:return 'NOT_FOUND'
            del self._items[key];return 'REMOVED'
        fail('INVALID_OPERATION')


STATUS_CODES={0:'SUCCESS',-128:'DENIED',-25291:'UNAVAILABLE',-25293:'DENIED',
              -25299:'DUPLICATE',-25300:'NOT_FOUND',-25308:'LOCKED_OR_INTERACTION_REQUIRED',
              -34018:'ENTITLEMENT_REQUIRED'}


class UnavailableConsent:
    def require(self,binding,operation):fail('NATIVE_PROVISIONING_UNAVAILABLE')


class NativeBackend:
    """Prepared native API boundary; not connected to any public command.

    A future genuine local UI must supply a reviewed action-time consent checker.
    It must bind this exact same-user metadata and one operation, expire promptly,
    and not derive consent from a bearer or task credential. No such checker is
    supplied here. Tests inject only an in-memory API and synthetic consent.
    """
    def __init__(self,*,consent=None,api=None):
        self.consent=consent if consent is not None else UnavailableConsent()
        self._api=api
    def apply(self,binding,operation,secret):
        binding.check()
        if operation not in ('store','replace','status','remove'):fail('INVALID_OPERATION')
        if operation in ('store','replace'):
            if type(secret)is not bytes:fail('INVALID_TOKEN')
            try:token_bytes(secret.decode('ascii'))
            except UnicodeError:fail('INVALID_TOKEN')
        elif secret is not None:fail('INVALID_INPUT')
        self.consent.require(binding.metadata(),operation)
        binding.check()
        # Lazy load only after future action-specific consent. Default denies
        # before loading frameworks or making any Keychain call.
        if self._api is None:
            from .keychain_backend import SecurityAPI
            self._api=SecurityAPI()
        query={'kSecClass':'kSecClassGenericPassword','kSecAttrService':SERVICE,
               'kSecAttrAccount':binding.metadata()['account'],
               'kSecAttrSynchronizable':False,'kSecUseDataProtectionKeychain':True,
               'kSecUseAuthenticationUI':'kSecUseAuthenticationUIFail'}
        attrs={'kSecValueData':secret,'kSecAttrAccessible':'kSecAttrAccessibleWhenUnlockedThisDeviceOnly'} if secret is not None else {}
        # No enumeration, return-data flag, cached auth or alternate item scope.
        try:status=self._api.call(operation,query,attrs)
        except Exception:fail('OUTCOME_UNKNOWN' if operation!='status' else 'UNAVAILABLE')
        if type(status)is not int:fail('OUTCOME_UNKNOWN' if operation!='status' else 'UNAVAILABLE')
        code=STATUS_CODES.get(status,'BACKEND_ERROR')
        if code=='SUCCESS':return {'store':'STORED','replace':'REPLACED','status':'PRESENT','remove':'REMOVED'}[operation]
        return code


def synthetic_apply(raw,binding,backend):
    if type(backend)is not MemoryKeychain:fail('SYNTHETIC_BACKEND_REQUIRED')
    operation,secret=parse_input(raw,binding)  # All scope/input checks precede access.
    status=backend.apply(binding,operation,secret)
    return {'schema':1,'mode':'SYNTHETIC_ONLY','backend':'MEMORY_ONLY','status':status,
            'operation':operation,'binding':binding.metadata(),'pairing':False,'effects':0}


def read_frame(fd,deadline):
    def read(count):
        left=deadline-time.monotonic()
        if left<=0 or not select.select([fd],[],[],left)[0]:fail('INPUT_TIMEOUT')
        chunk=os.read(fd,count)
        if not chunk:fail('INPUT_INCOMPLETE')
        return chunk
    header=b''
    while not header.endswith(b'\n'):
        if len(header)>=6:fail('INPUT_SIZE')
        header+=read(1)
    if re.fullmatch(rb'[1-9][0-9]{0,4}\n',header) is None:fail('INVALID_FRAME')
    length=int(header)
    if length>MAX_INPUT:fail('INPUT_SIZE')
    raw=b''
    while len(raw)<length:raw+=read(length-len(raw))
    # One frame only; reject an already queued suffix before backend access.
    if select.select([fd],[],[],0)[0] and os.read(fd,1):fail('INVALID_FRAME')
    return raw


def synthetic_main(*,fd=0,output=None):
    """One length-framed payload; terminal echo is off before READY is emitted."""
    output=output if output is not None else sys.stdout
    prior=None;is_tty=os.isatty(fd)
    def emit(value):output.write(json.dumps(value,sort_keys=True)+'\n');output.flush()
    try:
        if is_tty:
            prior=termios.tcgetattr(fd);tty.setraw(fd,termios.TCSAFLUSH)
            if termios.tcgetattr(fd)[3] & (termios.ECHO|termios.ECHONL):fail('NO_ECHO_UNAVAILABLE')
        binding=synthetic_binding()
        emit({'schema':1,'status':'READY','mode':'SYNTHETIC_ONLY','backend':'MEMORY_ONLY',
              'input_mode':'RAW_TTY_NO_ECHO' if is_tty else 'PIPE','max_bytes':MAX_INPUT,
              'deadline_seconds':INPUT_SECONDS,'binding':binding.metadata()})
        raw=read_frame(fd,time.monotonic()+INPUT_SECONDS)
        emit(synthetic_apply(raw,binding,MemoryKeychain()));return 0
    except ProvisioningError as error:
        emit({'schema':1,'status':'REJECTED','code':error.code,'mode':'SYNTHETIC_ONLY','effects':0});return 2
    except (KeyboardInterrupt,SystemExit):
        emit({'schema':1,'status':'REJECTED','code':'INTERRUPTED','mode':'SYNTHETIC_ONLY','effects':0});return 2
    except Exception:
        # Never print exception text, raw input, backend response or traceback.
        emit({'schema':1,'status':'REJECTED','code':'UNAVAILABLE','mode':'SYNTHETIC_ONLY','effects':0});return 2
    finally:
        if prior is not None:
            # Drop any unread input before restoring echo. This is terminal
            # hygiene, not a claim of Python or platform memory erasure.
            try:termios.tcsetattr(fd,termios.TCSAFLUSH,prior)
            except (OSError,termios.error):
                emit({'schema':1,'status':'REJECTED','code':'TERMINAL_RESTORE_FAILED','mode':'SYNTHETIC_ONLY','effects':0})
                return 2
