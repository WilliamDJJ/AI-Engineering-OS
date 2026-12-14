"""Restricted shared HTTPS transport for Site requests and signed callbacks.

Internal envelopes preserve exact Site 1.1/S1 signed bytes. DNS runs in an owned,
reaped subprocess. Numeric connect + verified original-host TLS forbids rebinding.
No ambient proxy/cookie/auth, redirect, retry, or alternate destination exists.
"""
from pathlib import Path
from urllib.parse import urlsplit
import base64
import ipaddress
import json
import re
import select
import socket
import ssl
import sys
import time
from .local import Rejected, fields
from .relay import opaque, integer, wire, parse
from .protocol.rendering import content_sha256 as sha

HEADERS=frozenset(('content-type','webhook-id','webhook-timestamp','webhook-signature','x-mcp-subscription-id'))
DENIED=tuple(ipaddress.ip_network(x) for x in ('64:ff9b::/96','64:ff9b:1::/48','2002::/16','2001::/32','::ffff:0:0/96','::/96'))
PATHS=frozenset(('/api/agent/v1/claim','/api/agent/v1/ack','/api/agent/v1/reconcile','/api/agent/v1/heartbeat','/api/agent/v1/events','/api/agent/v1/events/reconcile','/api/agent/v1/deliveries/reconcile','/api/agent/v1/deliveries/claim','/api/agent/v1/deliveries/report'))


def public_ip(value):
    try:ip=ipaddress.ip_address(value)
    except ValueError as e:raise Rejected('Invalid DNS address') from e
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified or getattr(ip,'ipv4_mapped',None) or any(ip.version==n.version and ip in n for n in DENIED):raise Rejected('Forbidden DNS address')
    # ISATAP embeds an IPv4 address in a transition IID.
    if ip.version==6 and ((int(ip)>>32)&0xffffffff) in (0x00005efe,0x02005efe):raise Rejected('Transition address forbidden')
    return str(ip)


def url(value,allowed):
    if not isinstance(value,str) or len(value)>2048 or not value.isascii() or any(ord(c)<33 or ord(c)==127 for c in value) or '\\' in value:raise Rejected('Canonical HTTPS URL required')
    try:p=urlsplit(value);port=p.port
    except ValueError as e:raise Rejected('Malformed HTTPS authority') from e
    if p.scheme!='https' or p.username or p.password or p.fragment or p.query or port not in (None,443) or not p.hostname:raise Rejected('HTTPS authority/path rejected')
    host=p.hostname
    if p.netloc!=host or host!=host.lower() or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+',host):raise Rejected('Noncanonical DNS hostname')
    try:ipaddress.ip_address(host)
    except ValueError:pass
    else:raise Rejected('Numeric callback host forbidden')
    if host.rsplit('.',1)[-1].isdigit() or host.endswith(('.localhost','.local','.internal')):raise Rejected('Special-use callback host')
    if 'https://'+host not in allowed:raise Rejected('Callback origin not approved')
    path=p.path or '/'
    if '%' in path or any(x in ('.','..') for x in path.split('/')):raise Rejected('Ambiguous callback path')
    return host,path


def delivery(value,expected,*,now):
    fields(value,{'schema','device_id','subscription_id','origin_binding_id','event_id','delivery_id','attempt_id','kind','url','headers','body_base64','body_sha256','expires_at'})
    if type(value['schema'])is not int or value['schema']!=1 or value['kind'] not in ('verification','event'):raise Rejected('Delivery schema/kind unsupported')
    for k in ('device_id','subscription_id','origin_binding_id','event_id'):
        if value[k]!=expected[k]:raise Rejected('Foreign delivery binding')
    for k in ('delivery_id','attempt_id'):opaque(value[k])
    integer(value['expires_at'],1)
    if not now<value['expires_at']<=now+90:raise Rejected('Expired/unbounded delivery')
    host,path=url(value['url'],expected['allowed_origins'])
    h=value['headers']
    if not isinstance(h,dict) or len(h)>len(HEADERS):raise Rejected('Fixed callback headers required')
    seen=set()
    for k,v in h.items():
        if not isinstance(k,str) or k.lower() not in HEADERS or k.lower() in seen or not isinstance(v,str) or not v.isascii() or any(ord(c)<32 or ord(c)==127 for c in v) or len(v)>2048:raise Rejected('Callback header rejected')
        seen.add(k.lower())
    if {k.lower():v for k,v in h.items()}.get('content-type')!='application/json':raise Rejected('Exact JSON content type required')
    try:body=base64.b64decode(value['body_base64'],validate=True)
    except (ValueError,TypeError) as e:raise Rejected('Exact encoded body required') from e
    if len(body)>262144 or sha(body)!=value['body_sha256']:raise Rejected('Callback signed body mismatch/overflow')
    return host,path,body


def site_delivery(value,context,*,now):
    """Map exact supplied 1.1 envelope using separately authenticated binding.

    This legacy pure fixture mapper accepts a separately supplied normalized
    context. S1 production-shaped binding is validated by relay_responses and
    consumed by SiteSession; this helper does not authenticate or send bytes.
    """
    fields(value,{'delivery_id','attempt_id','url','headers','body','expires_at','kind'})
    fields(context,{'device_id','subscription_id','origin_binding_id','event_id','allowed_origins'})
    if not isinstance(value['body'],str):raise Rejected('Exact UTF-8 callback body required')
    try:raw=value['body'].encode('utf-8')
    except UnicodeError as e:raise Rejected('Invalid callback scalar text') from e
    if type(value['expires_at'])is not int or not now<value['expires_at']<=now+12:raise Rejected('Exact 12-second callback attempt bound')
    headers=value['headers']
    if not isinstance(headers,dict) or set(headers)!={'Content-Type','webhook-id','webhook-timestamp','webhook-signature','X-MCP-Subscription-Id'}:raise Rejected('Exact Site callback headers required')
    if headers['X-MCP-Subscription-Id']!=context['subscription_id'] or headers['webhook-id']!=context['event_id']:raise Rejected('Callback context differs')
    normalized={'schema':1,**{k:context[k] for k in ('device_id','subscription_id','origin_binding_id','event_id')},**{k:value[k] for k in ('delivery_id','attempt_id','url','headers','expires_at','kind')},'body_base64':base64.b64encode(raw).decode(),'body_sha256':sha(raw)}
    delivery(normalized,context,now=now);return normalized


def signature_message(path,timestamp,nonce,body):
    if path not in PATHS:raise Rejected('Unsupported Site endpoint')
    integer(timestamp,1)
    from .local import canonical_uuid
    canonical_uuid(nonce)
    if not isinstance(body,bytes) or len(body)>262144:raise Rejected('Exact bounded signing bytes required')
    return f'relay-v1\nPOST\n{path}\n{timestamp}\n{nonce}\n{sha(body)}'.encode()


def resolve(host,*,domain=None,timeout=2):
    from .provider import OwnedChild
    code="import socket,json,sys; r=socket.getaddrinfo(sys.argv[1],443,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP); print(json.dumps(sorted(set(x[4][0] for x in r))))"
    rc,out,err=OwnedChild(domain).run([sys.executable,'-I','-B','-S','-c',code,host],Path(sys.executable).parent,timeout=min(2,timeout),category='RELAY_DNS',output_limit=4096)
    if rc or err.strip():raise Rejected('DNS unavailable')
    addresses=parse(out)
    if not isinstance(addresses,list) or not 1<=len(addresses)<=16:raise Rejected('DNS answer count rejected')
    return sorted(set(public_ip(x) for x in addresses))


def response(raw,*,final=False,limit=16384):
    """Bounded HTTP/1 response framing. No trailers, extensions or decompression."""
    if type(limit)is not int or not 1<=limit<=1048576:raise Rejected('Response limit rejected')
    if len(raw)>limit+16384:raise Rejected('Callback response overflow')
    head,sep,data=raw.partition(b'\r\n\r\n')
    if len(head)>16384:raise Rejected('Callback header overflow')
    if not sep:
        if final:raise Rejected('Incomplete callback response')
        return None
    lines=head.split(b'\r\n');parts=lines[0].split(b' ')
    if len(parts)<2 or parts[0] not in (b'HTTP/1.1',b'HTTP/1.0') or not re.fullmatch(rb'[2-5][0-9][0-9]',parts[1]):raise Rejected('Malformed callback status')
    headers={}
    for line in lines[1:]:
        k,colon,v=line.partition(b':');k=k.lower()
        if not colon or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9a-z-]+",k) or k in headers or any(c<32 or c==127 for c in v):raise Rejected('Malformed/duplicate callback header')
        headers[k]=v.strip()
    if b'content-encoding' in headers:raise Rejected('Unsupported response encoding')
    if b'transfer-encoding' in headers:
        if headers[b'transfer-encoding'].lower()!=b'chunked' or b'content-length' in headers:raise Rejected('Ambiguous/unsupported response framing')
        body=bytearray();at=0
        while True:
            end=data.find(b'\r\n',at)
            if end<0:
                if len(data)-at>16 or final:raise Rejected('Truncated/malformed chunk size')
                return None
            size=data[at:end]
            if not re.fullmatch(rb'[0-9a-fA-F]{1,8}',size):raise Rejected('Unsupported chunk size/extension')
            count=int(size,16);at=end+2
            if len(body)+count>limit:raise Rejected('Callback body overflow')
            if len(data)<at+count+2:
                if final:raise Rejected('Truncated callback chunk')
                return None
            if data[at+count:at+count+2]!=b'\r\n':raise Rejected('Chunk framing/trailer rejected')
            if count==0:
                if len(data)!=at+2:raise Rejected('Trailers/extra callback bytes forbidden')
                return int(parts[1]),bytes(body)
            body.extend(data[at:at+count]);at+=count+2
    if b'content-length' in headers:
        length=headers[b'content-length']
        if not re.fullmatch(rb'[0-9]{1,7}',length) or int(length)>limit:raise Rejected('Callback length rejected')
        count=int(length)
        if len(data)>count:raise Rejected('Extra callback bytes')
        if len(data)<count:
            if final:raise Rejected('Truncated callback response')
            return None
    elif not final:return None
    if len(data)>limit:raise Rejected('Callback body overflow')
    return int(parts[1]),data


class IsolatedTLSBoundary:
    """Private fixture seam. Exact test domain + explicit host/port/CA only.

    The socket and TLS handshake remain real. DNS/port mapping is synthetic.
    Never admitted by a public command or a production Domain.
    """
    def __init__(self,domain,*,hosts,port,context):
        self.domain=domain;self.hosts=tuple(hosts);self.port=port;self.context=context
        self.check(domain)
        if not self.hosts or any(not h.endswith('.example.test') for h in self.hosts):raise Rejected('Synthetic host suffix required')
        if type(port)is not int or not 1024<=port<=65535:raise Rejected('Isolated ephemeral port required')
        if not isinstance(context,ssl.SSLContext) or not context.check_hostname or context.verify_mode!=ssl.CERT_REQUIRED:raise Rejected('Verified fixture TLS required')
    def check(self,domain):
        from .domain import Domain
        from .admission import Admission
        if not isinstance(domain,Domain) or not isinstance(domain.admission,Admission):raise Rejected('Actual isolated admission required')
        if domain is not self.domain or not domain.admission.test or domain.closed:raise Rejected('Isolated transport requires the exact active test admission')
        domain.check();domain.require_writer()


class CallbackTransport:
    def __init__(self,domain=None,*,boundary=None):
        if boundary is not None:
            if type(boundary)is not IsolatedTLSBoundary:raise Rejected('Exact isolated TLS boundary required')
            boundary.check(domain)
        self.domain=domain;self.boundary=boundary
    def addresses(self,host,deadline):
        if self.boundary is not None:
            self.boundary.check(self.domain)
            if host not in self.boundary.hosts:raise Rejected('Unbound isolated host')
            return ['127.0.0.1']
        return resolve(host,domain=self.domain,timeout=min(2,deadline-time.monotonic()))
    def peer(self,sock,ip):
        actual=sock.getpeername()[0]
        if self.boundary is not None:
            self.boundary.check(self.domain)
            if actual!='127.0.0.1' or ip!=actual:raise Rejected('Isolated peer differs')
        elif public_ip(actual)!=ip:raise Rejected('Actual peer differs from pinned address')
    def poll(self,deadline):
        from .health import CURRENT
        scope=CURRENT.get()
        if scope:scope.poll()
        if self.domain:
            if self.domain.stopping:raise Rejected('Stopped callback')
            guard=getattr(self.domain,'control_effect_guard',None)
            if guard:guard()
        if time.monotonic()>=deadline:raise TimeoutError('Bounded callback deadline')
    def io(self,sock,fn,deadline):
        while True:
            self.poll(deadline)
            try:return fn()
            except (ssl.SSLWantReadError,BlockingIOError):select.select([sock],[],[],min(.05,max(0,deadline-time.monotonic())))
            except ssl.SSLWantWriteError:select.select([],[sock],[],min(.05,max(0,deadline-time.monotonic())))
    def send(self,value,expected,*,deadline=None):
        host,path,body=delivery(value,expected,now=time.time());deadline=min(deadline if deadline is not None else float('inf'),time.monotonic()+10,time.monotonic()+value['expires_at']-time.time())
        return self.exchange(host,path,value['headers'],body,deadline=deadline,response_limit=16384)
    def exchange(self,host,path,headers,body,*,deadline,response_limit):
        # Shared implementation; callers validate their distinct exact request policy.
        try:
            self.poll(deadline);ips=self.addresses(host,deadline);self.poll(deadline)
        except (OSError,Rejected,TimeoutError) as error:
            return {'status':None,'body':b'','possible_send':False,'disposition':'NOT_SENT','error':'timeout' if isinstance(error,TimeoutError) else 'dns_denied','visibility':'UNPROVEN'}
        ip=ips[0];family=socket.AF_INET6 if ':' in ip else socket.AF_INET
        context=self.boundary.context if self.boundary is not None else ssl.create_default_context()
        if context.verify_mode!=ssl.CERT_REQUIRED or not context.check_hostname:raise Rejected('Verified hostname TLS required')
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        # Socket timeout bounds connect; all later I/O polls control/health at 50ms.
        sock=socket.socket(family,socket.SOCK_STREAM);possible=False
        try:
            connect_deadline=min(deadline,time.monotonic()+3)
            sock.setblocking(False)
            import errno
            code=sock.connect_ex((ip,self.boundary.port if self.boundary else 443))
            if code not in (0,errno.EINPROGRESS,errno.EWOULDBLOCK):raise OSError(code,'Pinned connection failed')
            while code:
                self.poll(connect_deadline)
                if select.select([],[sock],[],.05)[1]:
                    code=sock.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR)
                    if code:raise OSError(code,'Pinned connection failed')
            self.peer(sock,ip)
            tls=context.wrap_socket(sock,server_hostname=host,do_handshake_on_connect=False);sock=tls
            self.io(sock,sock.do_handshake,connect_deadline)
            self.peer(sock,ip)
            self.poll(deadline)
            raw=('POST '+path+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\nContent-Length: '+str(len(body))+'\r\n'+''.join(k+': '+v+'\r\n' for k,v in headers.items())+'\r\n').encode()+body
            sent=0
            while sent<len(raw):
                possible=True;n=self.io(sock,lambda:sock.send(raw[sent:]),deadline)
                if not n:raise OSError('Connection closed during send')
                sent+=n
            received=bytearray()
            while True:
                chunk=self.io(sock,lambda:sock.recv(4096),deadline)
                received.extend(chunk)
                parsed=response(bytes(received),final=not chunk,limit=response_limit)
                if parsed is not None:
                    status,data=parsed;break
            if 300<=status<400:raise Rejected('Callback redirect forbidden')
            # Body stays in memory for the authenticated verification-report path.
            return {'status':status,'body':data,'possible_send':True,'disposition':'CALLBACK_HTTP_ACCEPTED' if 200<=status<300 else 'HTTP_REJECTED','visibility':'UNPROVEN'}
        except (OSError,Rejected,TimeoutError) as error:
            return {'status':None,'body':b'','possible_send':possible,'disposition':'OUTCOME_UNKNOWN' if possible else 'NOT_SENT','category':type(error).__name__,'error':('tls_failed' if isinstance(error,ssl.SSLError) and not possible else 'redirect_denied' if 'redirect' in str(error).lower() else 'response_too_large' if any(x in str(error).lower() for x in ('overflow','length rejected')) else 'outcome_unknown' if possible else 'timeout' if isinstance(error,TimeoutError) else 'network_error'),'visibility':'UNPROVEN'}
        finally:sock.close()


from .relay_site import SiteAdapter


def verification_window(*,claim_delay,work_seconds,remaining=12):
    # Bounds are ceilings, never proof of elapsed real health or reliable delivery.
    if any(type(x) not in (int,float) or not 0<=x<=35 for x in (claim_delay,work_seconds,remaining)):raise Rejected('Invalid timing observation')
    return {'active':False,'category':'VERIFICATION_DEADLINE_UNSATISFIABLE'} if claim_delay+work_seconds>=remaining else {'active':False,'category':'SYNTHETIC_BUDGET_ONLY_NOT_VERIFIED'}
