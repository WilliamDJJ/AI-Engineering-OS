"""Site 1.1/S1 fixed response validation and immutable receipt comparisons.

The supplied structural schema is supplemented by its authoritative S1 prose:
callback_state may be null. No server clock or receipt identity is invented.
"""
from datetime import datetime
from functools import lru_cache
from importlib.resources import files
import json
import re
from .local import Rejected, fields
from . import relay as R

NAMES={'events/reconcile':'event_reconcile','deliveries/claim':'delivery_claim',
       'deliveries/report':'delivery_report','deliveries/reconcile':'delivery_reconcile'}
ERROR_STATUSES={400,401,403,404,409,413,415,503}
OBSERVATIONS={'notification','callback_state','callback_receipt','original_entry_consumption','user_visibility'}

class SiteError(Rejected):
    def __init__(self,status,code):
        self.status=status;self.code=code
        super().__init__('SITE_ERROR '+str(status)+' '+code)


def utc(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z',value):
        raise Rejected('Exact UTC millisecond timestamp required')
    try:return datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()
    except ValueError as e:raise Rejected('Invalid UTC timestamp') from e


@lru_cache(maxsize=1)
def schemas():
    return json.loads(files('bridge.mac_local').joinpath('data/relay/responses-S1-schema.json').read_bytes())['responses']


def shape(v,s,path=''):
    # S1 explicitly permits null for quiet events without a notification outbox.
    if path.endswith('.callback_state') and v is None:return
    for key in ('oneOf','anyOf'):
        if key in s:
            valid=0
            for option in s[key]:
                try:shape(v,option,path);valid+=1
                except Rejected:pass
            if not valid or (key=='oneOf' and valid!=1):raise Rejected('Response union mismatch '+path)
            return
    if 'const' in s and (type(v)is not type(s['const']) or v!=s['const']):raise Rejected('Response constant mismatch '+path)
    if 'enum' in s and not any(type(v)is type(x) and v==x for x in s['enum']):raise Rejected('Response enum mismatch '+path)
    kind=s.get('type')
    types={'object':dict,'array':list,'string':str,'integer':int,'boolean':bool,'null':type(None)}
    if kind and type(v)is not types[kind]:raise Rejected('Response type mismatch '+path)
    if kind=='object':
        fields(v,set(s.get('required',[])),set(s.get('properties',{}))-set(s.get('required',[])))
        for k,x in v.items():shape(x,s['properties'][k],path+'.'+k)
    elif kind=='array':
        if not s.get('minItems',0)<=len(v)<=s.get('maxItems',1000):raise Rejected('Response array bound')
        for x in v:shape(x,s['items'],path+'[]')
    elif kind=='string':
        if not s.get('minLength',0)<=len(v)<=s.get('maxLength',1048576):raise Rejected('Response text bound')
        if s.get('pattern') and re.search(s['pattern'],v) is None:raise Rejected('Response text pattern')
        if s.get('format')=='date-time':utc(v)
    elif kind=='integer':
        R.integer(v,s.get('minimum',0))
        if v>s.get('maximum',9007199254740991):raise Rejected('Response integer bound')


def binding(value,config=None):
    fields(value,{'owner_binding','agent_id','subscription_id','plan_id','event_name','event_id','kind','job_id','origin_binding_id','origin_verified'})
    for k,v in value.items():
        if k not in ('job_id','origin_verified'):R.opaque(v)
    if config and (value['owner_binding']!=config['owner_id'] or value['agent_id']!=config['device_id']):raise Rejected('Foreign delivery owner/device')
    if value['event_name']!='engineering.attention' or value['subscription_id']!=value['origin_binding_id']:raise Rejected('Foreign subscription/origin/event name')
    if value['kind']=='verification':
        if value['job_id'] is not None or value['origin_verified'] is not False:raise Rejected('Pre-job verification cannot claim a job or verified origin')
    elif value['kind']=='event':
        R.opaque(value['job_id'])
        if value['origin_verified'] is not True:raise Rejected('Application delivery requires verified origin')
    else:raise Rejected('Unknown delivery kind')
    return value


def delivery(value,config=None):
    from . import relay_site as S
    b=binding(value['binding'],config)
    if b['kind']!=value['kind']:raise Rejected('Delivery kind mismatch')
    h=value['headers']
    if h['Content-Type']!='application/json' or h['webhook-id']!=b['event_id'] or h['X-MCP-Subscription-Id']!=b['subscription_id']:raise Rejected('Signed header binding differs')
    from .relay_transport import HEADERS
    if {k.lower() for k in h}!=HEADERS:raise Rejected('Exact callback headers required')
    for v in h.values():
        if not v.isascii() or len(v)>2048 or any(ord(c)<32 or ord(c)==127 for c in v):raise Rejected('Unsafe callback header')
    if not re.fullmatch(r'[0-9]{1,12}',h['webhook-timestamp']):raise Rejected('Invalid webhook timestamp')
    raw=value['body'].encode('utf-8');body=R.parse(raw,limit=262144)
    if value['kind']=='verification':
        fields(body,{'type','challenge'})
        if body['type']!='verification':raise Rejected('Invalid verification body')
        R.text(body['challenge'],200)
    else:
        fields(body,{'eventId','name','timestamp','data','cursor'})
        if body['eventId']!=b['event_id'] or body['name']!=b['event_name'] or body['cursor'] is not None:raise Rejected('Application event binding differs')
        utc(body['timestamp']);p=dict(body['data']);digest=p.pop('payload_sha256',None);S.payload(p)
        if R.sha(R.wire(p))!=digest or any(p[k]!=b[k] for k in ('job_id','plan_id','origin_binding_id')):raise Rejected('Application payload binding differs')
    return value


def event_receipt(value):
    if value['callback_state'] not in (None,'ready','inflight','retry','dead','suppressed','webhook_received'):raise Rejected('Unknown callback observation')
    if value['callback_receipt']!=('webhook_received' if value['callback_state']=='webhook_received' else 'unconfirmed'):raise Rejected('Inconsistent callback receipt')
    for k in ('event_receipt_id','event_id','return_id','plan_id','origin_binding_id','local_submission_id'):R.opaque(value[k])
    for k in ('sequence','revision'):R.integer(value[k],1)
    from .conversation import hash_value
    for k in ('payload_sha256','approved_material_sha256'):hash_value(value[k])
    return value


def match_event(receipt,request,previous=None):
    keys={'event_id','return_id','sequence','payload_sha256','plan_id','revision','origin_binding_id','local_submission_id','approved_material_sha256','core_state'}
    if any(receipt[k]!=request[k] for k in keys):raise Rejected('Immutable event receipt differs')
    immutable={k:v for k,v in receipt.items() if k not in OBSERVATIONS}
    if previous and immutable!={k:v for k,v in previous.items() if k not in OBSERVATIONS}:raise Rejected('Event receipt identity/content changed')
    return immutable


def report(value,request=None,previous=None):
    if value['report_receipt_id']!='report_'+value['attempt_id']:raise Rejected('Actual report receipt identity differs')
    if (value['status'] is None)==(value['error'] is None):raise Rejected('Report must retain exact status or error')
    if value['received']!=(value['receipt']=='webhook_received'):raise Rejected('Report received/receipt differs')
    if value['received'] and (not value['applied'] or value['state']!='webhook_received' or value['status'] is None or not 200<=value['status']<300):raise Rejected('Inconsistent applied callback receipt')
    if not value['applied'] and (value['state']!='late_report_unapplied' or value['received']):raise Rejected('Late report cannot apply')
    if request and any(value[k]!=request.get(k) for k in ('delivery_id','attempt_id','status','error')):raise Rejected('Report input/receipt mismatch')
    if previous and {k:v for k,v in value.items() if k!='duplicate'}!={k:v for k,v in previous.items() if k!='duplicate'}:raise Rejected('Durable report receipt changed')
    return value


def response(name,status,raw,*,request=None,config=None):
    from . import relay_site as S
    if name not in S.REQUESTS:raise Rejected('Unknown Site endpoint')
    if type(status)is not int:raise Rejected('Actual HTTP status required')
    limit=1048576 if name in ('claim','deliveries/claim') else 16384
    value=R.parse(raw,limit=limit)
    if status!=200:
        if status not in ERROR_STATUSES:raise Rejected('Unsupported Site HTTP status')
        shape(value,schemas()['error']);R.opaque(value['error']);R.text(value['message'],2000)
        raise SiteError(status,value['error'])
    shape(value,schemas()[NAMES.get(name,name)])
    if name=='claim' and value['job'] is not None:
        S.snapshot(value['job'],owner=config['owner_id'] if config else None)
        if value['lease']['generation']!=value['lease_generation']:raise Rejected('Lease generation alias differs')
        R.integer(value['lease_generation'],1);R.text(value['lease']['token'])
        if request and request.get('resume_job_id',value['job']['job_id'])!=value['job']['job_id']:raise Rejected('Resume returned another job')
    elif name=='ack':
        if request and any(value[k]!=request['local_run_id'] if k=='local_submission_id' else value[k]!=request[k] for k in ('local_submission_id','import_sha256','approved_material_sha256')):raise Rejected('ACK immutable import differs')
    elif name=='reconcile':
        if value['generation']!=value['lease_generation'] or value['local_run_id']!=value['local_submission_id'] or value['job_id']!=value['import_key']:raise Rejected('Reconcile aliases differ')
        nullable=('local_submission_id','import_sha256','target_mapping_version','local_document_revision')
        if any(value[k] is None for k in nullable) and not all(value[k] is None for k in nullable):raise Rejected('Partial immutable import binding')
        if value['local_submission_id'] is None and value['core_state'] is not None:raise Rejected('Core state before import')
        if request and value['job_id']!=request['job_id']:raise Rejected('Foreign reconcile job')
    elif name=='heartbeat':
        if value['cancel_requested'] and value['execution_authority'] is not False:raise Rejected('Cancellation cannot grant authority')
    elif name in ('events','events/reconcile'):
        if value.get('event') is not None:
            event_receipt(value['event'])
            if name=='events' and request:match_event(value['event'],request)
            if name=='events/reconcile' and request and value['event']['event_id']!=request['event_id']:raise Rejected('Foreign event receipt')
        if name=='events' and (value['accepted'] is not True or ('notification' in value and value['notification']!=value['event']['notification'])):raise Rejected('Inconsistent ingestion receipt')
    elif name=='deliveries/claim' and value['delivery'] is not None:delivery(value['delivery'],config)
    elif name=='deliveries/report':report(value,request)
    elif name=='deliveries/reconcile':
        binding(value['binding'],config)
        if request and any(value[k]!=request[k] for k in ('delivery_id','attempt_id')):raise Rejected('Foreign delivery receipt')
        if value['report'] is not None:
            report(value['report'])
            if any(value['report'][k]!=value[k] for k in ('delivery_id','attempt_id')):raise Rejected('Foreign nested report')
        expected='webhook_received' if value['report'] and value['report']['received'] else 'unconfirmed'
        if value['transport_outcome']!=expected:raise Rejected('Receipt does not establish transport outcome')
    for k in ('lease_generation','control_generation'):
        if k in value:R.integer(value[k],1 if k=='lease_generation' else 0)
    return value
