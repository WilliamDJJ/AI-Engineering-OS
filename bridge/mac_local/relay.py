"""Versioned INTERNAL relay consumer on the existing single-writer journal.

This is not a wire protocol or another queue. Site 1.1/S1 responses are implemented by relay_session.SiteSession. Both
consumers remain isolated until actual pairing and independent admission. Wall expiry alone never grants authority after restart.
"""
from contextlib import contextmanager
from pathlib import Path
import json
import math
import re
import time
import uuid
from .local import Rejected, fields, strict_json, canonical_uuid, render_spec
from .protocol.rendering import canonical_json_bytes as encode, content_sha256 as sha

MAX_BYTES=262144
CONTRACT_SHA='1a1736fbed27d7ce3335767df26d5b0ad830a16873ce74736bb3823f12fc5bc4'
STATES=('PUBLISHED_BACKLOG','RUNNING','HUMAN_BLOCKER','READY_FOR_HUMAN_REVIEW','CANCELLED','LATE_AFTER_CANCEL','OUTCOME_UNKNOWN','RETRYABLE_ERROR','RECONCILIATION_REQUIRED','REPAIR_REQUIRED','HELD')


def integer(v,minimum=0):
    if type(v)is not int or not minimum<=v<=9007199254740991:raise Rejected('Exact bounded integer required')
    return v


def text(v,limit=256):
    if not isinstance(v,str) or not v.strip() or len(v)>limit or any(c in v for c in ('\r','\x00')) or any(0xD800<=ord(c)<=0xDFFF for c in v):raise Rejected('Bounded Unicode scalar LF text required')
    return v


def opaque(v):
    text(v)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}',v) or v.startswith(('/', 'file:')) or '..' in v:raise Rejected('Opaque scoped reference required')
    return v


def wire(value,*,limit=MAX_BYTES):
    def check(v,depth=0):
        if depth>32:raise Rejected('Wire nesting exceeds bound')
        if isinstance(v,str):
            if any(c in v for c in ('\r','\x00')) or any(0xD800<=ord(c)<=0xDFFF for c in v):raise Rejected('Invalid scalar text')
        elif v is None or type(v)is bool:pass
        elif type(v)is int:
            if abs(v)>9007199254740991:raise Rejected('Unsafe integer')
        elif isinstance(v,list):
            if len(v)>1000:raise Rejected('Wire array too large')
            for x in v:check(x,depth+1)
        elif isinstance(v,dict):
            if len(v)>100:raise Rejected('Wire object too large')
            for k,x in v.items():
                if not isinstance(k,str) or not k.isascii():raise Rejected('Fixed ASCII schema keys required')
                check(x,depth+1)
        else:raise Rejected('Unsupported wire number/type')
    check(value)
    raw=json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
    if len(raw)>limit:raise Rejected('Wire body too large')
    return raw


def parse(raw,*,limit=MAX_BYTES):
    if not isinstance(raw,bytes) or len(raw)>limit:raise Rejected('Bounded wire bytes required')
    # Lexically disallow exponent/decimal numbers as well as negative zero.
    def number(s):
        if s=='-0':raise Rejected('Ambiguous numeric spelling')
        return int(s)
    def pairs(items):
        out={}
        for k,v in items:
            if k in out:raise Rejected('Duplicate wire key')
            out[k]=v
        return out
    try:value=json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_int=number,parse_float=lambda _:(_ for _ in ()).throw(Rejected('Integer wire numbers only')),parse_constant=lambda _:(_ for _ in ()).throw(Rejected('Nonfinite number')))
    except (ValueError,UnicodeError,RecursionError) as e:raise Rejected('Malformed wire JSON') from e
    wire(value,limit=limit);return value


def material(value):
    from .conversation import render_plan
    fields(value,{'schema','renderer','target','discussion','outline','actions','limits','cancel_policy','final_boundary'})
    if type(value['schema'])is not int or value['schema'] not in (1,2) or type(value['renderer'])is not int or value['renderer']!=1:raise Rejected('Unknown material renderer/schema')
    d=value['discussion'];fields(d,{'title','goal','constraints','acceptance_criteria','non_goals','decisions','open_questions'})
    text(d['title'],200);text(d['goal'],8000)
    for k in ('constraints','acceptance_criteria','non_goals','decisions','open_questions'):
        if not isinstance(d[k],list) or len(d[k])>40 or (k=='acceptance_criteria' and not d[k]):raise Rejected('Explicit bounded discussion fields required')
        for s in d[k]:text(s,1000)
    if not isinstance(value['outline'],list) or not 1<=len(value['outline'])<=100:raise Rejected('Approved outline required')
    for s in value['outline']:text(s,10000)
    t=value['target'];fields(t,{'project_ref','mode','folder'});text(t['project_ref'],240)
    acts=value['actions']
    if acts not in (['publish'],['publish','execute'],['register','publish'],['register','publish','execute'],['promote','publish'],['promote','publish','execute']):raise Rejected('Unsupported exact action sequence')
    if t['mode']=='new_idea':
        name=text(t['folder'],100)
        if 'promote' not in acts or name in ('.','..') or name[-1] in '. ' or re.search(r'[<>:"/\\|?*\x00-\x1f]',name):raise Rejected('Approved safe single Desktop folder required')
    elif t['mode'] in ('registered','existing_project'):
        if t['folder'] is not None or ('register' in acts)!=(t['mode']=='existing_project') or 'promote' in acts:raise Rejected('Target/action mismatch')
    else:raise Rejected('Unknown target mode')
    fields(value['limits'],{'objects','runs'})
    for v in value['limits'].values():
        if v is not None:integer(v,1)
    if value['limits']['objects'] is not None and value['limits']['objects']<(3 if 'promote' in acts else 1):raise Rejected('Object ceiling below requested workflow')
    if 'execute' in acts and value['limits']['runs'] is not None:raise Rejected('Remote run ceiling has no enforcing squad contract')
    if value['cancel_policy']!='WITHDRAW_UNSTARTED_RECONCILE_STARTED' or value['final_boundary']!='READY_FOR_HUMAN_REVIEW':raise Rejected('Unapproved final/cancel boundary')
    return {'material_sha256':sha(wire(value)),'scope_sha256':sha(wire({'project_ref':t['project_ref'],'scope':d['goal'],'acceptance_criteria':d['acceptance_criteria']})),
            'spec_sha256':sha(render_spec(d)),'plan_sha256':sha(render_plan(d,value['outline']))}


def validate_config(value):
    if value is None:return None
    fields(value,{'schema','enabled','contract_sha256','relay_id','owner_id','device_id','targets','callback_origins'},{'site_origin','admission'})
    if type(value['schema'])is not int or value['schema'] not in (1,2) or type(value['enabled'])is not bool:raise Rejected('Relay configuration version required')
    from .conversation import hash_value
    hash_value(value['contract_sha256'])
    for k in ('relay_id','owner_id','device_id'):opaque(value[k])
    if not isinstance(value['targets'],dict) or not 1<=len(value['targets'])<=100:raise Rejected('Reviewed finite target map required')
    for ref,t in value['targets'].items():
        text(ref,240);fields(t,{'version','mode','root','identity','project_id','folder'})
        if type(t['version'])is int:integer(t['version'],1)
        else:text(t['version'],240)
        if t['mode'] not in ('registered','existing_project','new_idea'):raise Rejected('Unknown local target mode')
        if not Path(t['root']).is_absolute():raise Rejected('Local mapping must bind an absolute owned root')
    origins=value['callback_origins']
    if not isinstance(origins,list) or len(origins)>16 or len(set(origins))!=len(origins):raise Rejected('Bounded reviewed callback origins required')
    from .relay_transport import url
    for origin in origins:url(origin+'/',origins)
    if 'site_origin' in value:
        origin=value['site_origin'];host,path=url(origin+'/',[origin])
        if origin!='https://'+host or path!='/':raise Rejected('Exact reviewed Site origin required')
    if value['schema']==2:
        from .relay_admission import policy
        if 'site_origin' not in value or 'admission' not in value:raise Rejected('RELAY_SETUP_ADMISSION_REQUIRED')
        policy(value['admission'])
    elif 'admission' in value or value['enabled']:raise Rejected('PAIRING_DISABLED: historical relay schema is disabled')
    return value


def capability(config=None):
    value=validate_config((config or {}).get('relay'))
    return {'schema':1,'contract_version':'1.1','response_mapping':'SITE_1.1_S1_IMPLEMENTED','state':'DISABLED_PAIRING' if value else 'UNCONFIGURED',
            'pairing':False,'http_available':False,'transport_implementation':'PINNED_HTTPS_IMPLEMENTED',
            'core_composition':'SITE_SESSION_RUNNER_EXISTING_MEMBER','authorization':'DISABLED',
            'credential_provider':'UNAVAILABLE','credential_provider_implementation':'NATIVE_HELPER_SCOPED_USE_GRANT','setup_action_input':'NATIVE_SECURE_INPUT_AND_PUBLIC_P1','public_key_recovery':'ORIGINAL_GENERATION_SCOPED_READ','private_site_gate':'EXACT_HEADER_IMPLEMENTED_PROVIDER_UNAVAILABLE','live_integration':'NOT_RUN','contract_sha256':CONTRACT_SHA,
            'pairing_preparation':'P1_COMMON_JOURNAL_REAL_ADAPTER_UNAVAILABLE','owner_pin':'UNCONFIGURED','credential_host':'DEDICATED_ADHOC_MAC_HELPER_PREPARED','provisioning_adapter':'CLASSIC_LOGIN_KEYCHAIN_PREPARED_SYNTHETIC_ONLY','native_signer':'CRYPTOKIT_BOUND_SYNTHETIC_ONLY','native_key_creation':'IMPLEMENTED_DISABLED','native_consent_dispatch':'IMPLEMENTED_SYNTHETIC_VALIDATION','setup_plan':'INERT_PRIVATE_PLAN','live_setup_admission':False,'keychain_access':'DISABLED',
            'normalized_consumer':'COMMON_PHASED_ADMISSION', 'setup_admission_implementation':'REVIEWED_EVIDENCE_VALIDATOR', 'worker_admission_implementation':'EXACT_SCOPE_DEVICE_AUTHORITY', 'sites_ingress':'COORDINATOR_MEMORY_STDIN_NATIVE', 'automatic_renewal':'DURABLE_EXACT_SCOPE_ONLY', 'parent_receipt_adapter':'IMPLEMENTED_CONFIGURED_MEMBER_OBSERVATION','effects':0,
            'next_action':'Require independent Mac acceptance, secure owner/device pairing and private Site access before live connection.'}


def cloud_origin(origin,root):
    from .fs_identity import persistent
    fields(origin,{'schema','surface','route','relay_id','owner_id','device_id','origin_binding_id','subscription_id','project'})
    if type(origin['schema'])is not int or origin['schema']!=2 or origin['surface']!='WORK_CLOUD' or origin['route']!='RELAY':raise Rejected('Unsupported authenticated cloud origin')
    for k in ('relay_id','owner_id','device_id','origin_binding_id','subscription_id'):opaque(origin[k])
    if origin['project']!=persistent(Path(root)):raise Rejected('Cloud local projection root replaced')
    return origin


def cloud_source(source,origin,kind):
    from .conversation import digest
    fields(source,{'schema','kind','role','explicit_command','origin_sha256','approval','provenance'})
    if source['schema']!=2 or type(source['schema'])is not int or source['kind']!='CLOUD_CLIENT_ATTESTATION' or source['role']!='user' or kind!='aios-submit' or source['explicit_command']!=kind or source['origin_sha256']!=digest(origin):raise Rejected('Exact cloud approval attestation required')
    if source['provenance']!='AUTHENTICATED_RELAY_APPROVAL_NOT_HOST_HISTORY':raise Rejected('Cloud attestation cannot claim local/host history')


def guard(domain,e,*,token=None):
    if e.get('schema')!=2:return None
    if domain.admission.config.get('relay',{}).get('schema')==2:
        from .relay_admission import validate_worker
        validate_worker(domain)
    session=getattr(domain,'relay_session',None)
    if session is None:raise Rejected('Relay requires fresh instance reconciliation')
    return session.require(e['submission_id'],token=token)


class Relay:
    """Private normalized backend; one Domain owner, existing events and blobs.

    Real use requires the owned concrete Connection and common phased admission.
    Standalone synthetic adapters require isolated admission. No CLI injection
    flag, environment bypass or loading a member profile exists here.
    """
    def __init__(self,domain,workflow,config,adapter,*,clock=time.monotonic,wall=time.time,checkpoint=lambda _:None):
        domain.require_writer();validate_config(config)
        if getattr(adapter,'connection',None) is not None:
            adapter.connection.check()
            if adapter.connection.domain is not domain or adapter.connection.config!=config:raise Rejected('Foreign relay composition')
        elif not domain.admission.test or not getattr(adapter,'synthetic',False):raise Rejected('PAIRING_DISABLED: production relay admission is unavailable')
        if getattr(domain,'relay_session',None) is not None:raise Rejected('One relay session per writer')
        self.d=domain;self.w=workflow;self.config=config;self.adapter=adapter;self.clock=clock;self.wall=wall;self.checkpoint=checkpoint
        self.leases={};self.cursor=None;self.claim_turn=True;self.due=0;self.closed=False;domain.relay_session=self
    def close(self):
        self.closed=True;self.leases.clear()
        if getattr(self.d,'relay_session',None)is self:self.d.relay_session=None
    def rows(self,kind,key):
        from .conversation import rows
        return rows(self.d,kind,key)
    def commit(self,kind,key,value):
        self.d.require_writer()
        if self.d.store.db.in_transaction:raise Rejected('Relay cannot nest a network-spanning transaction')
        with self.d.store.db:self.d.store.event(kind,key,value)
        self.checkpoint(kind+':commit')
    def once(self,kind,key,value):
        old=self.rows(kind,key)
        if old and old!=[value]:raise Rejected('Conflicting immutable relay record')
        if not old:self.commit(kind,key,value)
        return value
    def record(self,sid):
        old=self.rows('RELAY_IMPORT',canonical_uuid(sid))
        if len(old)!=1:raise Rejected('Missing or contradictory durable import')
        value=strict_json(self.d.store.read_blob(old[0]['sha256']))
        if value['submission_id']!=sid:raise Rejected('Import identity changed')
        return value
    def import_site_job(self,snapshot):
        from . import relay_site as site
        from .conversation import uid
        from datetime import datetime
        self.before_io();site.snapshot(snapshot,owner=self.config['owner_id'])
        m=snapshot['approved_material'];mapped=self.config['targets'].get(m['target']['project_ref'])
        if mapped is None or not isinstance(mapped['version'],str):raise Rejected('Site requires exact reviewed string mapping version')
        sid=uid(self.d.domain_id,{'relay':self.config['relay_id'],'import_key':snapshot['job_id']})
        binding=site.import_material(snapshot,sid,mapped['version'],1);raw=wire(binding,limit=1048576)
        blob=self.d.store.blob(encode(binding));self.once('RELAY_SITE_IMPORT',sid,{'local_blob_sha256':blob,'wire_import_sha256':sha(raw)})
        a=snapshot['approval'];h=material(m)
        job={'schema':1,**{k:self.config[k] for k in ('relay_id','owner_id','device_id')},'job_id':snapshot['job_id'],'import_key':snapshot['job_id'],'plan_id':snapshot['plan_id'],'revision':snapshot['revision'],'material':m,'hashes':h,'approval':{'approval_id':a['approval_id'],'owner_id':a['owner_binding'],'approved_at':int(datetime.fromisoformat(a['approved_at'].replace('Z','+00:00')).timestamp()),'action':'APPROVE_AND_SUBMIT','plan_id':snapshot['plan_id'],'revision':snapshot['revision'],'origin_binding_id':snapshot['origin_binding_id'],'hashes':h},'origin':{'surface':'WORK_CLOUD','origin_binding_id':snapshot['origin_binding_id'],'subscription_id':snapshot['origin_binding_id']},'predecessor':None}
        return self.import_job(job)
    def site_import(self,sid):
        old=self.rows('RELAY_SITE_IMPORT',sid)
        if len(old)!=1:raise Rejected('Exact Site import unavailable')
        value=strict_json(self.d.store.read_blob(old[0]['local_blob_sha256']))
        if sha(wire(value,limit=1048576))!=old[0]['wire_import_sha256']:raise Rejected('Site import bytes differ')
        return value
    def import_job(self,job):
        from .conversation import digest,uid
        from .fs_identity import persistent
        self.before_io();self.d.check();wire(job,limit=1048576)
        fields(job,{'schema','relay_id','owner_id','device_id','job_id','import_key','plan_id','revision','material','hashes','approval','origin','predecessor'})
        if type(job['schema'])is not int or job['schema']!=1:raise Rejected('Unknown normalized schema')
        for k in ('relay_id','owner_id','device_id'):
            if job[k]!=self.config[k]:raise Rejected('Foreign normalized owner/device/relay')
        for k in ('job_id','import_key','plan_id'):opaque(job[k])
        if job['import_key']!=job['job_id']:raise Rejected('Stable import key required')
        integer(job['revision'],1);hashes=material(job['material'])
        if hashes!=job['hashes']:raise Rejected('Approved document/material bytes differ')
        a=job['approval'];fields(a,{'approval_id','owner_id','approved_at','action','plan_id','revision','origin_binding_id','hashes'})
        opaque(a['approval_id']);integer(a['approved_at'],1)
        if a['action']!='APPROVE_AND_SUBMIT' or any(a[k]!=job[k] for k in ('owner_id','plan_id','revision','hashes')):raise Rejected('Exact approved tool action required')
        origin=job['origin'];fields(origin,{'surface','origin_binding_id','subscription_id'})
        if origin['surface']!='WORK_CLOUD' or a['origin_binding_id']!=origin['origin_binding_id']:raise Rejected('Unsupported/forged origin')
        opaque(origin['origin_binding_id']);opaque(origin['subscription_id'])
        target=job['material']['target'];mapped=self.config['targets'].get(target['project_ref'])
        if mapped is None or any(mapped[k]!=target[k] for k in ('mode','folder')):raise Rejected('No exact reviewed local target map')
        root=Path(mapped['root'])
        if persistent(root)!=mapped['identity']:raise Rejected('Local target replaced')
        if mapped['mode']=='registered':
            p=self.w.provider.project(next((r['key'] for r in self.d.store.db.execute('SELECT key FROM projects') if self.d.store.project(r['key'])['data']['root']==str(root)),''))
            if p['project_id']!=mapped['project_id']:raise Rejected('Registered target ID differs')
        sid=uid(self.d.domain_id,{'relay':job['relay_id'],'import_key':job['import_key']})
        imports=list(self.d.store.db.execute("SELECT key FROM events WHERE kind='RELAY_IMPORT' LIMIT 101"))
        if len(imports)>100 or (len(imports)==100 and not any(x['key']==sid for x in imports)):raise Rejected('Bounded relay inventory exceeded')
        for old in imports:
            prior=self.record(old['key'])['job']
            if old['key']!=sid and (prior['approval']['approval_id']==a['approval_id'] or (prior['plan_id'],prior['revision'])==(job['plan_id'],job['revision'])):raise Rejected('Approved revision already imported under another job')
        runtime={'admission_sha256':self.d.admission.sha,'revision':self.d.admission.config.get('revision',0),'package_sha256':self.d.admission.config['source_sha256']}
        record={'runtime':runtime,'job':job,'target':mapped,'submission_id':sid,'local_plan_id':uid(sid,{'remote_plan':job['plan_id'],'remote_revision':job['revision']}),'local_revision':1}
        self.d.store.blob(encode(record));self.once('RELAY_IMPORT',sid,{'sha256':digest(record)})
        self.project(sid);return sid
    def project(self,sid):
        from .conversation import Conversation,digest,uid
        r=self.record(sid);j=r['job'];m=j['material'];t=r['target'];c=Conversation(t['root'])
        origin={'schema':2,'surface':'WORK_CLOUD','route':'RELAY',**{k:j[k] for k in ('relay_id','owner_id','device_id')},**{k:j['origin'][k] for k in ('origin_binding_id','subscription_id')},'project':t['identity']}
        source={'schema':2,'kind':'CLOUD_CLIENT_ATTESTATION','role':'user','explicit_command':'aios-submit','origin_sha256':digest(origin),'approval':j['approval'],'provenance':'AUTHENTICATED_RELAY_APPROVAL_NOT_HOST_HISTORY'}
        c.summary({'discussion':m['discussion'],'outline':m['outline']},origin,r['local_plan_id'],checkpoint=self.checkpoint)
        plan=c.documents(r['local_plan_id']);permit=self.d.admission
        if r['runtime']!={'admission_sha256':permit.sha,'revision':permit.config.get('revision',0),'package_sha256':permit.config['source_sha256']}:raise Rejected('Imported admission changed; explicit reviewed continuation required')
        if any(plan[k]!=j['hashes'][k] for k in ('spec_sha256','plan_sha256')):raise Rejected('Local renderer differs')
        root=str(permit.layout.desktop/t['folder']) if t['mode']=='new_idea' else t['root']
        e={'schema':2,'submission_id':sid,'origin':origin,'source':source,'plan':plan,'request_id':uid(plan['plan_id'],{k:plan[k] for k in ('revision','spec_sha256','plan_sha256')}),'domain':self.d.envelope,'admission_sha256':permit.sha,'revision':permit.config.get('revision',0),'package_sha256':permit.config['source_sha256'],'target':{'mode':t['mode'],'root':root,'project_id':t['project_id'],'folder':t['folder']},**{k:m[k] for k in ('actions','limits','cancel_policy','final_boundary')}}
        c.write(c.base(sid)+'/envelope.json',e);self.checkpoint('import:envelope')
        self.once('RELAY_ENVELOPE',sid,{'sha256':digest(e),'root':str(c.root)})
        return c,e
    def validate(self,c,e):
        from .conversation import digest
        r=self.record(e['submission_id']);old=self.rows('RELAY_ENVELOPE',e['submission_id'])
        if old!=[{'sha256':digest(e),'root':str(c.root)}] or r['target']['identity']!=c.plans.identity:raise Rejected('Envelope is not the exact committed relay import')
    def ack_binding(self,sid):
        from .conversation import digest
        r=self.record(sid);return {'job_id':r['job']['job_id'],'device_id':r['job']['device_id'],'local_run_id':sid,'import_sha256':digest(r)}
    def before_io(self):
        if getattr(self,'connection',None) is not None:self.connection.check()
        else:
            from .conversation import active_guard
            active_guard(self.d)
        if self.closed or self.d.store.db.in_transaction:raise Rejected('No I/O after close or during transaction')
    def ack(self,sid):
        binding=self.ack_binding(sid)
        if not self.rows('RELAY_ACK_INTENT',sid):
            self.once('RELAY_ACK_INTENT',sid,binding)
            # Intent means possible send. Any subsequent entry is readback only.
            self.before_io();self.adapter.ack(binding);self.checkpoint('ack:response')
        self.before_io();receipt=self.adapter.reconcile(binding)
        self.before_io();self.accept_reconciliation(sid,receipt);return receipt
    def accept_reconciliation(self,sid,receipt):
        from .conversation import digest,LOCK
        fields(receipt,{'binding','acknowledged','lease_generation','control_generation','cancelled','server_time','expires_at','receipt_id'})
        if receipt['binding']!=self.ack_binding(sid) or receipt['acknowledged']is not True:raise Rejected('ACK_UNKNOWN: exact same-device durable import unconfirmed')
        for k in ('lease_generation','control_generation','server_time','expires_at'):integer(receipt[k],0 if k=='control_generation' else 1)
        opaque(receipt['receipt_id'])
        if type(receipt['cancelled'])is not bool:raise Rejected('Exact cancellation required')
        ttl=receipt['expires_at']-receipt['server_time']
        if ttl>90 or abs(self.wall()-receipt['server_time'])>5:raise Rejected('Lease clock/expiry unconfirmed')
        previous=self.rows('RELAY_LEASE_OBSERVED',sid)
        if previous and receipt['server_time']<previous[-1]['server_time']:raise Rejected('Late lease response')
        if previous and receipt['server_time']==previous[-1]['server_time'] and receipt['expires_at']!=previous[-1]['expires_at']:raise Rejected('Conflicting same-time lease')
        self.once('RELAY_ACK_RECEIPT',sid,{'binding':receipt['binding'],'receipt_id':receipt['receipt_id']})
        controls=self.rows('RELAY_CONTROL',sid);value={k:receipt[k] for k in ('lease_generation','control_generation','cancelled')}
        if controls:
            last=controls[-1]
            if any(value[k]<last[k] for k in ('lease_generation','control_generation')) or (last['cancelled'] and not value['cancelled']):raise Rejected('Stale/revoked generation cannot restore authority')
            if value['control_generation']==last['control_generation'] and value['cancelled']!=last['cancelled']:raise Rejected('Conflicting same-generation control')
        c,e=self.project(sid)
        with c.tree.lock(LOCK):
            if not controls or value!=controls[-1]:self.commit('RELAY_CONTROL',sid,value)
            if value['cancelled'] and not self.rows('RELAY_CANCELLED',sid):
                self.once('RELAY_CANCELLED',sid,{'control_generation':value['control_generation'],'started_work':'RECONCILE_ONLY','remote_stop':'NOT_PROVEN'})
        if not previous or receipt!=previous[-1]:self.commit('RELAY_LEASE_OBSERVED',sid,receipt)
        self.leases.pop(sid,None)
        if not value['cancelled'] and receipt['expires_at']>self.wall()+5:
            self.leases[sid]={'token':digest(value),'deadline':self.clock()+receipt['expires_at']-self.wall()-5,'mono':self.clock(),'wall':self.wall()}
        self.checkpoint('lease:accepted')
    def require(self,sid,*,token=None):
        if getattr(self,'connection',None) is not None:self.connection.check()
        else:
            from .conversation import active_guard
            active_guard(self.d)
        from .conversation import digest
        if self.closed:raise Rejected('Relay session closed')
        current=self.leases.get(sid)
        if not current or self.clock()>=current['deadline'] or self.clock()<current['mono'] or abs((self.wall()-current['wall'])-(self.clock()-current['mono']))>2:
            self.leases.pop(sid,None);raise Rejected('Fresh lease reconciliation required')
        controls=self.rows('RELAY_CONTROL',sid)
        if not controls or controls[-1]['cancelled'] or current['token']!=digest(controls[-1]) or (token is not None and token!=current['token']):raise Rejected('Cancelled or stale control/claim')
        receipts=self.rows('RELAY_ACK_RECEIPT',sid)
        if len(receipts)!=1 or receipts[0]['binding']!=self.ack_binding(sid):raise Rejected('No exact durable ACK receipt')
        r=self.record(sid)
        if r['job']['predecessor'] is not None:
            prior=canonical_uuid(r['job']['predecessor'])
            prior_record=self.record(prior)
            if prior_record['job']['plan_id']!=r['job']['plan_id'] or prior_record['job']['revision']>=r['job']['revision']:raise Rejected('Invalid successor relationship')
            from .conversation import uid
            prior_rid=uid(prior_record['local_plan_id'],{'revision':prior_record['local_revision'],**{k:prior_record['job']['hashes'][k] for k in ('spec_sha256','plan_sha256')}})
            effects=[self.d.store.effect(prior_rid+':'+kind) for kind in ('create','assign','execute','project','resource','scaffold')]
            unresolved=any(effect is not None and effect['disposition']!='COMMITTED' for effect in effects)
            prior_request=self.d.store.request(prior_rid,required=False)
            started=any(effect is not None and effect['kind']=='execute' for effect in effects)
            if not self.rows('RELAY_CANCELLED',prior) or unresolved or (started and (not prior_request or prior_request['phase']!='COMPLETED' or not prior_request['handoff'])):raise Rejected('Prior work requires exact reconciliation')
        return current['token']
    def unit(self,sid,client=None):
        self.ready_return=None
        self.require(sid);c,e=self.project(sid)
        coordinator=BorrowedCoordinator(self,c.root,client if client is not None else getattr(self,'member_client',None))
        try:result=coordinator.step(e)
        except (Rejected,OSError,TimeoutError) as error:
            result=coordinator.failure_return(e,error)
        try:
            if result.get('return_id'):self.enqueue(sid,result)
            return result
        finally:self.ready_return=None
    def tick(self,client=None):
        # One unit; request/dependency/control scheduling stays owned by Runner.
        self.due=self.clock()+2
        ids=[r['key'] for r in self.d.store.db.execute("SELECT key FROM events WHERE kind='RELAY_IMPORT' ORDER BY key LIMIT 101")]
        if len(ids)>100:raise Rejected('Bounded relay inventory exceeded')
        order=[i for i in ids if self.cursor is None or i>self.cursor]+[i for i in ids if self.cursor is not None and i<=self.cursor]
        if not order or self.claim_turn:
            self.claim_turn=False
            self.before_io();value=self.adapter.claim();self.before_io()
            return {'imported':self.import_job(value)} if value is not None else None
        self.claim_turn=True
        sid=order[0];self.cursor=sid
        # Reconcile before every resumed work unit. No claimed persisted lease.
        self.ack(sid)
        pending=[v for v in self.rows('RELAY_OUTBOX',sid) if not self.rows('RELAY_EVENT_RECEIPT',v['event_id'])]
        if pending:return self.send_event(sid,pending[0])
        try:self.require(sid)
        except Rejected:
            c,e=self.project(sid);coordinator=BorrowedCoordinator(self,c.root,client if client is not None else getattr(self,'member_client',None));context=coordinator.failure_context(e)
            cancelled=bool(self.rows('RELAY_CANCELLED',sid));state=('LATE_AFTER_CANCEL' if context['effects'] else 'CANCELLED') if cancelled else 'RECONCILIATION_REQUIRED'
            result=c.make_return(e,state,'No new engineering authority; preserve the original import and reconcile its existing obligations.\n',{'category':'RELAY_CONTROL_OR_LEASE_HOLD','context':context})
            self.enqueue(sid,result);return result
        return self.unit(sid,client)
    def enqueue(self,sid,result):
        from .conversation import digest,uid
        c,e=self.project(sid)
        m=c.read('.ai/conversation/returns/'+canonical_uuid(result['return_id'])+'/manifest.json')
        if m!=result or m['submission_id']!=sid or m['origin']!=e['origin'] or sha(c.tree.read(m['body_relative']))!=m['payload_sha256'] or m['state'] not in STATES:raise Rejected('Exact immutable core return required')
        # Only unit() can publish readiness, immediately following actual supervise.
        if m['state']=='READY_FOR_HUMAN_REVIEW':
            self.require(sid)
            if getattr(self,'ready_return',None)!=digest(m):raise Rejected('Fresh independent handoff eligibility required')
        history=self.rows('RELAY_OUTBOX',sid)
        if any(v['sequence']!=i+1 for i,v in enumerate(history)) or len({v['event_id'] for v in history})!=len(history):raise Rejected('Outbox sequence/identity conflict')
        for v in history:
            if v['return_id']==m['return_id']:
                if v['return_sha256']!=digest(m):raise Rejected('Changed return ID')
                return v
        seq=len(history)+1
        value={'schema':1,'event_id':uid(sid,{'return':m['return_id']}),'sequence':seq,'submission_id':sid,'job_id':self.record(sid)['job']['job_id'],'return_id':m['return_id'],'return_sha256':digest(m),'body_sha256':m['payload_sha256'],'core_state':m['state'],'type':'blocked.user' if m['state']=='HUMAN_BLOCKER' else 'review.ready' if m['state']=='READY_FOR_HUMAN_REVIEW' else 'progress','origin':{k:v for k,v in e['origin'].items() if k!='project'},'summary':m['state'].replace('_',' ').capitalize()}
        self.commit('RELAY_OUTBOX',sid,value);return value
    def delivery_attempt(self,sid,value,transport):
        from .relay_transport import delivery
        from .conversation import digest
        r=self.record(sid);j=r['job'];origin=j['origin']
        events=[v for v in self.rows('RELAY_OUTBOX',sid) if v['event_id']==value.get('event_id')]
        if value.get('kind')!='event' or len(events)!=1 or value.get('body_sha256')!=sha(wire(events[0])):raise Rejected('Callback body is not the exact committed normalized event')
        expected={'device_id':j['device_id'],'origin_binding_id':origin['origin_binding_id'],'subscription_id':origin['subscription_id'],'event_id':value['event_id'],'allowed_origins':self.config['callback_origins']}
        delivery(value,expected,now=self.wall())
        key=value['attempt_id'];binding={'delivery_id':value['delivery_id'],'attempt_id':key,'submission_id':sid,'envelope_sha256':sha(wire(value))}
        old=self.rows('RELAY_DELIVERY_INTENT',key)
        if old and old!=[binding]:raise Rejected('Callback attempt binding changed')
        if not old:
            self.once('RELAY_DELIVERY_INTENT',key,binding)
            self.before_io();result=transport.send(value,expected)
            minimal={k:result[k] for k in ('status','possible_send','disposition','visibility')}
            self.once('RELAY_DELIVERY_RESULT',key,minimal)
        saved=self.rows('RELAY_DELIVERY_RESULT',key)
        if saved and not self.rows('RELAY_DELIVERY_REPORT_INTENT',key):
            self.once('RELAY_DELIVERY_REPORT_INTENT',key,binding)
            self.before_io();self.adapter.delivery_report(binding,saved[0]);self.checkpoint('delivery:report')
        # Missing/unknown result is never permission to send this attempt again.
        self.before_io();receipt=self.adapter.delivery_receipt(binding)
        if receipt!={'kind':'REPORT_RECEIVED','binding':binding}:raise Rejected('Callback report unresolved')
        self.once('RELAY_DELIVERY_RECEIPT',key,receipt);return receipt
    def send_event(self,sid,event):
        from .conversation import digest
        if event not in self.rows('RELAY_OUTBOX',sid):raise Rejected('Uncommitted event')
        key=event['event_id'];binding={'event_id':key,'sequence':event['sequence'],'sha256':digest(event),'submission_id':sid}
        if not self.rows('RELAY_EVENT_INTENT',key):
            try:self.require(sid);evidence=False
            except Rejected:
                receipts=self.rows('RELAY_ACK_RECEIPT',sid)
                if len(receipts)!=1 or receipts[0]['binding']!=self.ack_binding(sid) or event['type']!='progress':raise Rejected('No exact evidence-only entitlement')
                if self.rows('RELAY_CANCELLED',sid) and event['core_state'] not in ('CANCELLED','LATE_AFTER_CANCEL','RECONCILIATION_REQUIRED'):raise Rejected('Cancelled result is not quiet reconciliation evidence')
                evidence=True
            self.once('RELAY_EVENT_INTENT',key,binding);self.before_io()
            if evidence:self.adapter.evidence_event(event)
            else:self.adapter.event(event)
            self.checkpoint('event:response')
        self.before_io();receipt=self.adapter.event_receipt(binding)
        if receipt!={'kind':'RELAY_INGESTED','binding':binding}:raise Rejected('Event ingestion remains unknown')
        self.once('RELAY_EVENT_RECEIPT',key,receipt);return receipt


# Imported late to keep pure material validation independent of operational state.
from .conversation import Coordinator


class BorrowedCoordinator(Coordinator):
    """Same preparation/native/handoff consumers; never submits/stops own writer."""
    def __init__(self,session,root,client):
        from .conversation import Conversation
        self.session=session;self.c=Conversation(root);self.client=client;self.test=session.d.admission.test
        self.config=Path(session.d.admission.config['config_path'])
    @contextmanager
    def runtime(self):
        self.session.d.require_writer();yield self.session.d,self.session.w
    def execute(self,e,saved):
        from .native import execute_operation
        self.current_operation=saved;self.session.require(e['submission_id'])
        result=execute_operation(self.session.d,self.session.w,saved['operation'],expected_project_root=e['target']['root'],
                                 publication_step=saved['operation']['operation']=='publish')
        if result.get('continuation')=='PENDING':return result
        self.c.journal(e['submission_id'],'NATIVE_RESULT',result);return result
    def step(self,e):
        from .conversation import source_ref,digest
        from .desktop_decisions import operation_tree
        sid=e['submission_id'];self.session.require(sid)
        rel=self.c.base(sid)+'/source-decision.json'
        if not self.c.tree.path(rel).exists():
            result=self.decision(self.session.d,e,'submit',source_ref(e))
            if result['disposition']!='CONFIRMED':return result
            tree,base=operation_tree(self.session.d);tree.write(base+'chat/'+sid+'/source.json',encode({'root':str(self.c.root),'envelope':e}))
            self.c.write(rel,result['decision']);return {'state':'SOURCE_CONFIRMED'}
        result=self.advance_step(e,self.c.read(rel))
        if result.get('state')=='READY_FOR_HUMAN_REVIEW':self.session.ready_return=digest(result)
        return result
