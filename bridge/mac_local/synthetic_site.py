"""Synthetic S1 service function boundary; no real remote service or authority."""
import copy,time
from importlib.resources import files
from . import relay as R,relay_responses as V

def examples():return R.parse(files('bridge.mac_local').joinpath('data/relay/responses-S1-fixtures.json').read_bytes(),limit=1048576)['examples']

class HTTP:
    """Synthetic in-memory destination with exact S1 idempotency, not a real Site."""
    synthetic=True;device_id='mac_a'
    def __init__(self,outer):
        self.o=outer;self.calls=[];self.ack=None;self.events={};self.reports={};self.claimed=False;self.generation=1;self.control=0;self.cancel=False
        self.job=copy.deepcopy(examples()['claim']['response']['job']);self.lose=None;self.before_commit=None;self.deliveries=[];self.active_attempts={};self.overrides={}
    def iso(self,seconds=0):
        from datetime import datetime,timezone
        return datetime.fromtimestamp(self.o.t+seconds,timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
    def post(self,path,headers,body,**bounds):
        name=path.removeprefix('/api/agent/v1/');request=R.parse(body,limit=16000);self.calls.append((name,copy.deepcopy(request),bounds))
        assert not self.o.f.domain.store.db.in_transaction;assert bounds['timeout']<=10
        assert bounds['response_limit']==(1048576 if name in ('claim','deliveries/claim') else 16384)
        if self.before_commit==name:self.before_commit=None;raise TimeoutError('Synthetic loss before remote commit')
        if name in self.overrides:return self.overrides[name](request)
        e=examples();result=None
        if name=='claim':
            if self.claimed and not request:return 200,R.wire(e['claim_empty']['response'])
            if request:self.generation+=1
            self.claimed=True;result=copy.deepcopy(e['claim']['response']);result['job']=self.job;result['lease'].update(generation=self.generation,expires_at=self.iso(90));result.update(lease_generation=self.generation,control_generation=self.control,cancel_requested=self.cancel)
        elif name=='ack':
            binding={k:v for k,v in request.items() if k not in ('lease_token','lease_generation','control_generation')}
            if self.ack and self.ack!=binding:return 409,R.wire({'error':'import_conflict','message':'Different import'})
            self.ack=binding;result=copy.deepcopy(e['ack']['response']);result.update(local_submission_id=request['local_run_id'],import_sha256=request['import_sha256'],approved_material_sha256=request['approved_material_sha256'],lease_generation=self.generation,control_generation=self.control)
        elif name=='reconcile':
            result=copy.deepcopy(e['reconcile' if self.ack else 'reconcile_before_ack']['response'])
            result.update(generation=self.generation,lease_generation=self.generation,control_generation=self.control,cancel_requested=self.cancel)
            for k in ('job_id','import_key','scope_sha256','revision','approved_material_sha256','spec_sha256','plan_sha256','origin_binding_id'):result[k]=self.job[k]
            result['approval_id']=self.job['approval']['approval_id']
            if self.ack:
                result.update(local_run_id=self.ack['local_run_id'],local_submission_id=self.ack['local_run_id'],import_sha256=self.ack['import_sha256'],target_mapping_version=self.ack['target_mapping_version'],local_document_revision=self.ack['local_document_revision'])
        elif name=='heartbeat':
            result=copy.deepcopy(e['heartbeat']['response']);result.update(lease_generation=self.generation,control_generation=self.control,cancel_requested=self.cancel,lease_expires_at=self.iso(90),execution_authority='subject_to_existing_local_gates' if self.ack and not self.cancel else False)
        elif name=='events/reconcile':result={'contract_version':'1.1','found':request['event_id'] in self.events,'event':self.events.get(request['event_id']),'execution_authority':False}
        elif name=='events':
            keys={'event_id','return_id','sequence','payload_sha256','plan_id','revision','origin_binding_id','local_submission_id','approved_material_sha256','core_state'}
            old=self.events.get(request['event_id']);receipt={**{k:request[k] for k in keys},'event_receipt_id':'evt_'+request['event_id'],'ingested_at':self.iso(),'notification':'queued' if request['type']!='progress' else 'none','callback_state':'ready' if request['type']!='progress' else None,'callback_receipt':'unconfirmed','original_entry_consumption':'unverified','user_visibility':'unverified'}
            if old:
                if any(old[k]!=request[k] for k in keys):return 409,R.wire({'error':'event_conflict','message':'Different event'})
                receipt=old
            else:self.events[request['event_id']]=receipt
            result={'contract_version':'1.1','accepted':True,'duplicate':old is not None,'ingestion':'relay_ingested','event':receipt,'execution_authority':False}
        elif name=='deliveries/claim':
            value=self.deliveries.pop(0) if self.deliveries else None
            if value:self.active_attempts[value['attempt_id']]=value
            result={'contract_version':'1.1','delivery':value}
        elif name=='deliveries/reconcile':
            attempt=self.active_attempts[request['attempt_id']];report=self.reports.get(request['attempt_id']);result={'contract_version':'1.1',**request,'binding':attempt['binding'],'expires_at':attempt['expires_at'],'expired':V.utc(attempt['expires_at'])<=self.o.t,'is_current_attempt':True,'current_delivery_state':'inflight','report':report,'transport_outcome':'webhook_received' if report and report['received'] else 'unconfirmed','execution_authority':False}
        elif name=='deliveries/report':
            old=self.reports.get(request['attempt_id'])
            if old:
                if any(old[k]!=request.get(k) for k in ('status','error')):return 409,R.wire({'error':'report_conflict','message':'Different report'})
                result={**old,'duplicate':True}
            else:
                late=V.utc(self.active_attempts[request['attempt_id']]['expires_at'])<=self.o.t
                received=not late and 200<=request.get('status',0)<300
                result={'contract_version':'1.1','delivery_id':request['delivery_id'],'attempt_id':request['attempt_id'],'report_receipt_id':'report_'+request['attempt_id'],'duplicate':False,'received':received,'state':'late_report_unapplied' if late else 'webhook_received' if received else 'retry','receipt':'webhook_received' if received else 'unconfirmed','status':request.get('status'),'error':request.get('error'),'reported_at':self.iso(),'applied':not late,'original_entry_consumption':'unverified','user_visibility':'unverified'}
                self.reports[request['attempt_id']]=result
        else:raise AssertionError(name)
        if self.lose==name:self.lose=None;raise TimeoutError('Synthetic loss after remote commit')
        return 200,R.wire(result,limit=bounds['response_limit'])
