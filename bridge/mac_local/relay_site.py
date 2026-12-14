"""Exact Site 1.1/S1 requests and authenticated response boundary.

Live pairing remains disabled. Isolated HTTP uses the same bounded serializers,
response validator and durable operation identities as the reviewed consumer.
"""
from datetime import datetime, timezone
import base64
from .local import Rejected, fields
from . import relay as R

CONTRACT_SHA='1a1736fbed27d7ce3335767df26d5b0ad830a16873ce74736bb3823f12fc5bc4'
TUPLE={'plan_id','revision','scope_sha256','approved_material_sha256','spec_sha256','plan_sha256','origin_binding_id'}
PAYLOAD={'job_id','plan_id','revision','origin_binding_id','local_submission_id','return_id','approved_material_sha256','core_state','type','summary'}
REQUESTS={
 'claim':(set(),{'resume_job_id'}),
 'ack':({'job_id','import_key','lease_token','lease_generation','control_generation','local_run_id','local_document_revision','target_mapping_version','approved_material_sha256','import_sha256'},set()),
 'reconcile':({'job_id'},set()),
 'heartbeat':({'job_id','lease_token','lease_generation','control_generation'},set()),
 'events':(PAYLOAD|{'lease_token','lease_generation','control_generation','event_id','sequence','evidence_only','payload_sha256'},{'blocker_kind'}),
 'events/reconcile':({'job_id','event_id'},set()),
 'deliveries/reconcile':({'delivery_id','attempt_id'},set()),
 'deliveries/claim':(set(),set()),
 'deliveries/report':({'delivery_id','attempt_id'},{'status','challenge','error'})}
ERRORS={'timeout','dns_denied','tls_failed','redirect_denied','network_error','response_too_large','expired','invalid_envelope','outcome_unknown'}


def snapshot(job,*,owner=None):
    R.wire(job,limit=1048576)
    fields(job,TUPLE|{'contract_version','job_id','import_key','project_ref','scope','acceptance_criteria','approved_material','documents','approval'})
    if job['contract_version']!='1.1' or job['job_id']!=job['import_key']:raise Rejected('Exact Site 1.1 immutable job required')
    for k in ('job_id','plan_id','origin_binding_id'):R.opaque(job[k])
    R.integer(job['revision'],1);m=job['approved_material'];h=R.material(m)
    expected={'scope_sha256':h['scope_sha256'],'approved_material_sha256':h['material_sha256'],'spec_sha256':h['spec_sha256'],'plan_sha256':h['plan_sha256']}
    if any(job[k]!=v for k,v in expected.items()):raise Rejected('Site material/document digest differs')
    if job['project_ref']!=m['target']['project_ref'] or job['scope']!=m['discussion']['goal'] or job['acceptance_criteria']!=m['discussion']['acceptance_criteria']:raise Rejected('Display projection differs from approved material')
    from .conversation import render_plan
    fields(job['documents'],{'spec','plan'})
    if job['documents']!={'spec':R.render_spec(m['discussion']).decode(),'plan':render_plan(m['discussion'],m['outline']).decode()}:raise Rejected('Exact rendered document bytes required')
    a=job['approval'];fields(a,TUPLE|{'approval_id','owner_binding','approved_at','source','role','explicit_command'})
    if any(a[k]!=job[k] for k in TUPLE) or (owner is not None and a['owner_binding']!=owner) or a['source']!='CLOUD_CLIENT_ATTESTATION' or a['role']!='user' or a['explicit_command']!='aios-submit':raise Rejected('Immutable Site approval differs')
    R.opaque(a['approval_id']);R.opaque(a['owner_binding'])
    # The supplied immutable fixture uses RFC3339 UTC; retain exact original text.
    import re
    if not isinstance(a['approved_at'],str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z',a['approved_at']):raise Rejected('Unsupported approval timestamp format')
    try:datetime.fromisoformat(a['approved_at'].replace('Z','+00:00'))
    except ValueError as e:raise Rejected('Invalid approval timestamp') from e
    return job


def import_material(job,submission,mapping,revision):
    snapshot(job);R.opaque(submission);R.text(mapping,240);R.integer(revision,1)
    return {'schema':1,'job':job,'target_mapping_version':mapping,'local_submission_id':submission,'local_document_revision':revision}


def payload(value):
    fields(value,PAYLOAD,{'blocker_kind'})
    R.integer(value['revision'],1);R.text(value['summary'],2000)
    for k in ('job_id','plan_id','origin_binding_id','local_submission_id','return_id'):R.opaque(value[k])
    from .conversation import hash_value
    hash_value(value['approved_material_sha256'])
    state=value['core_state'];kind=value['type']
    if state not in R.STATES or kind!=('blocked.user' if state=='HUMAN_BLOCKER' else 'review.ready' if state=='READY_FOR_HUMAN_REVIEW' else 'progress'):raise Rejected('Exact core outcome mapping required')
    if state=='HUMAN_BLOCKER':
        if value.get('blocker_kind') not in ('credential','decision','permission','manual_action'):raise Rejected('Concrete human blocker kind required')
    elif 'blocker_kind' in value:raise Rejected('Quiet progress cannot request user attention')
    return value


def request(name,value):
    if name not in REQUESTS:raise Rejected('Unknown Site endpoint')
    fields(value,*REQUESTS[name])
    for k,v in value.items():
        if k in ('revision','lease_generation','sequence','local_document_revision'):R.integer(v,1)
        elif k=='control_generation':R.integer(v)
        elif k.endswith('_sha256'):
            from .conversation import hash_value
            hash_value(v)
        elif k=='evidence_only':
            if type(v)is not bool:raise Rejected('Exact evidence-only boolean required')
        elif k=='status':
            if type(v)is not int or not 100<=v<=599:raise Rejected('Exact callback HTTP status required')
        else:R.text(v,2000 if k=='summary' else 200 if k=='challenge' else 256)
    if name=='ack' and value['job_id']!=value['import_key']:raise Rejected('ACK import key differs')
    if name=='events':
        p=payload({k:v for k,v in value.items() if k in PAYLOAD|{'blocker_kind'}})
        if R.sha(R.wire(p))!=value['payload_sha256']:raise Rejected('Exact wire result hash differs')
        if value['evidence_only'] and value['type']!='progress':raise Rejected('Evidence-only cannot emit attention/readiness')
    if name=='deliveries/report':
        if ('status' in value)==('error' in value) or ('error' in value and value['error'] not in ERRORS):raise Rejected('One exact status or categorized error required')
        if 'challenge' in value and not 200<=value.get('status',0)<300:raise Rejected('Challenge requires successful bounded response')
    return R.wire(value,limit=16000)


def ack(job,submission,mapping,revision,fence):
    fields(fence,{'lease_token','lease_generation','control_generation'})
    value={'job_id':job['job_id'],'import_key':job['job_id'],**fence,'local_run_id':submission,'local_document_revision':revision,'target_mapping_version':mapping,'approved_material_sha256':job['approved_material_sha256'],'import_sha256':R.sha(R.wire(import_material(job,submission,mapping,revision),limit=1048576))}
    request('ack',value);return value


def result_event(job,event,fence,*,evidence_only=False,blocker_kind=None):
    snapshot(job)
    if event['job_id']!=job['job_id'] or event['origin']['origin_binding_id']!=job['origin_binding_id']:raise Rejected('Foreign core event')
    p={'job_id':job['job_id'],'plan_id':job['plan_id'],'revision':job['revision'],'origin_binding_id':job['origin_binding_id'],'local_submission_id':event['submission_id'],'return_id':event['return_id'],'approved_material_sha256':job['approved_material_sha256'],'core_state':event['core_state'],'type':event['type'],'summary':event['summary']}
    if blocker_kind is not None:p['blocker_kind']=blocker_kind
    payload(p)
    value={**p,**fence,'event_id':event['event_id'],'sequence':event['sequence'],'evidence_only':evidence_only,'payload_sha256':R.sha(R.wire(p))}
    request('events',value);return value


class SiteAdapter:
    """One bounded signed exchange. Semantic replay is endpoint-specific.

    Concrete HTTPS is supplied by the owned Connection; earlier synthetic storage
    fixtures still require test admission. Live authorization remains disabled.
    """
    synthetic=True
    site_s1=True
    def __init__(self,config,*,domain=None,http=None,signer=None,clock=None,nonce=None,connection=None):
        self.status=R.capability(config);self.config=config.get('relay');self.domain=domain
        self.http=http;self.signer=signer;self.clock=clock;self.nonce=nonce
        self.connection=connection
        if connection is not None:
            from .relay_connection import Connection,SiteHTTP
            if type(connection)is not Connection or type(http)is not SiteHTTP or connection.domain is not domain or http.connection is not connection:raise Rejected('Owned concrete connection required')
            connection.check()
        elif any(x is not None for x in (domain,http,signer,clock,nonce)) and (domain is None or not domain.admission.test or not getattr(http,'synthetic',False)):
            raise Rejected('Isolated Site HTTP dependencies required')
        if http is not None and (self.config is None or http.device_id!=self.config['device_id']):raise Rejected('Configured device differs from registered HTTP device')
    def cycle(self):
        if self.connection is None:
            from .relay_connection import production_guard
            production_guard({'relay':self.config})
            raise Rejected('ADMITTED_CONNECTION_REQUIRED')
        self.connection.check()
        return self.connection.cycle()
    def exchange(self,name,value,operation_id):
        # Include native credential IPC/signing in the same cumulative Site
        # operation deadline; a nested worker budget can only shorten it.
        from .health import budget
        with budget(seconds=10,category='RELAY'):return self._exchange(name,value,operation_id)
    def _exchange(self,name,value,operation_id):
        if self.domain is None or self.http is None:self.cycle()
        from .conversation import active_guard,rows
        from .relay_transport import signature_message
        from .relay_responses import response
        from .health import CURRENT
        import time
        if self.connection is not None:self.connection.check()
        else:active_guard(self.domain)
        R.opaque(operation_id)
        if self.domain.store.db.in_transaction:raise Rejected('No Site I/O during transaction')
        raw=request(name,value);path='/api/agent/v1/'+name
        immutable={k:v for k,v in value.items() if name!='events' or k not in ('lease_token','lease_generation','control_generation','evidence_only')}
        binding={'endpoint':path,'body_sha256':R.sha(R.wire(immutable,limit=16000))}
        old=rows(self.domain,'RELAY_HTTP_INTENT',operation_id)
        if old:
            if old!=[binding]:raise Rejected('Site operation content conflict')
            if name not in ('ack','events','deliveries/report'):raise Rejected('SITE_RESPONSE_UNKNOWN: reconcile before a new observation')
        else:
            with self.domain.store.db:self.domain.store.event('RELAY_HTTP_INTENT',operation_id,binding)
        timestamp=R.integer(int(self.clock()),1);nonce=self.nonce()
        signature=self.connection.sign_request(path,timestamp,nonce,raw) if self.connection else self.signer(signature_message(path,timestamp,nonce,raw))
        headers={'content-type':'application/json','x-relay-agent-id':self.http.device_id,'x-relay-timestamp':str(timestamp),'x-relay-nonce':nonce,'x-relay-signature':base64.b64encode(signature).decode()}
        active_guard(self.domain)
        scope=CURRENT.get();timeout=10
        if scope:scope.poll();timeout=min(timeout,scope.deadline-time.monotonic()-.05)
        if timeout<=0:raise TimeoutError('Site scheduling deadline exhausted')
        limit=1048576 if name in ('claim','deliveries/claim') else 16384
        status,body=self.http.post(path,headers,raw,timeout=timeout,response_limit=limit)
        active_guard(self.domain)
        if scope:scope.poll()
        result=response(name,status,body,request=value,config=self.config)
        with self.domain.store.db:self.domain.store.event('RELAY_HTTP_RESPONSE',operation_id,{'status':status,'response_sha256':R.sha(body)})
        return result
