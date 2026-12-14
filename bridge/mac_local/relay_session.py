"""Durable Site S1 continuation using the existing Relay/Runner writer and store.

Transport work does not require an engineering import. Every tick is bounded by
its caller's health budget; no extra poller, worker, database or member bypass.
"""
import base64
import time
import uuid
from . import relay as R, relay_site as S, relay_responses as V
from .local import Rejected
from .conversation import digest, LOCK


class SiteSession(R.Relay):
    def __init__(self,domain,workflow,config,adapter,*,transport=None,**kwargs):
        if not getattr(adapter,'site_s1',False):raise Rejected('Exact Site S1 adapter required')
        super().__init__(domain,workflow,config,adapter,**kwargs)
        if adapter.domain is not domain or adapter.config!=config:raise Rejected('Site adapter ownership differs')
        self.transport=transport;self.fences={};self.reconciled=set();self.send_next=set()
        self.delivery_turn=True;self.report_cursor=None
    def call(self,name,value,key=None):
        self.before_io()
        result=self.adapter.exchange(name,value,key or str(uuid.uuid4()))
        self.before_io();return result
    def record_failure(self,error):
        from .conversation import failure_snapshot,digest
        value=failure_snapshot(self.d,error)
        key=digest({k:v for k,v in value.items() if k!='remaining_budget_ms'})
        if not self.rows('RELAY_FAILURE',key):
            with self.d.store.db:self.d.store.event('RELAY_FAILURE',key,value)

    def ack_binding(self,sid):
        imported=self.site_import(sid)
        return {'local_submission_id':sid,'import_sha256':R.sha(R.wire(imported,limit=1048576)),
                'approved_material_sha256':imported['job']['approved_material_sha256']}
    def observe(self,sid,value):
        """Persist maxima and cancellation even on read-only/unauthoritative replies."""
        control={'lease_generation':value['lease_generation'],'control_generation':value['control_generation'],
                 'cancelled':value['cancel_requested']}
        history=self.rows('RELAY_CONTROL',sid)
        if history:
            prior=history[-1]
            if any(control[k]<prior[k] for k in ('lease_generation','control_generation')) or (prior['cancelled'] and not control['cancelled']):
                self.leases.pop(sid,None);raise Rejected('Stale/revoked Site generation')
            if prior['control_generation']==control['control_generation'] and prior['cancelled']!=control['cancelled']:
                self.leases.pop(sid,None);raise Rejected('Contradictory Site control generation')
        c,e=self.project(sid)
        with c.tree.lock(LOCK):
            if not history or history[-1]!=control:
                self.leases.pop(sid,None);self.commit('RELAY_CONTROL',sid,control)
            if control['cancelled']:
                self.leases.pop(sid,None)
                self.once('RELAY_CANCELLED',sid,{'control_generation':control['control_generation'],'started_work':'RECONCILE_ONLY','remote_stop':'NOT_PROVEN'})
        return control
    def accept_claim(self,value):
        job=value['job']
        if job is None:return None
        from .relay_admission import check_job
        check_job(self.d,job)
        sid=self.import_site_job(job)
        control=self.observe(sid,value);self.leases.pop(sid,None)
        # Token stays in this instance. Restart first reconciles the durable import.
        self.fences[sid]={'lease_token':value['lease']['token'],**{k:control[k] for k in ('lease_generation','control_generation')}}
        return sid
    def reconcile(self,sid):
        imported=self.site_import(sid);job=imported['job']
        self.leases.pop(sid,None)
        value=self.call('reconcile',{'job_id':job['job_id']})
        for k in ('job_id','import_key','scope_sha256','revision','approved_material_sha256','spec_sha256','plan_sha256','origin_binding_id'):
            if value[k]!=job[k]:raise Rejected('Reconciled immutable job differs')
        if value['approval_id']!=job['approval']['approval_id']:raise Rejected('Reconciled approval differs')
        self.observe(sid,value)
        if value['local_submission_id'] is not None:
            expected={**self.ack_binding(sid),'target_mapping_version':imported['target_mapping_version'],
                      'local_document_revision':imported['local_document_revision']}
            if any(value[k]!=v for k,v in expected.items()):raise Rejected('Reconciled import conflicts with committed local bytes')
            self.once('RELAY_ACK_RECEIPT',sid,{'binding':self.ack_binding(sid),'confirmed_by':'SITE_IMMUTABLE_IMPORT'})
        elif self.rows('RELAY_ACK_RECEIPT',sid):raise Rejected('Confirmed Site import disappeared')
        self.reconciled.add(sid)
        return value
    def ack(self,sid):
        if sid not in self.reconciled:return self.reconcile(sid)
        if sid not in self.fences:
            value=self.call('claim',{'resume_job_id':self.record(sid)['job']['job_id']})
            if value['job'] is None:raise Rejected('Resume did not return assigned job')
            if self.accept_claim(value)!=sid:raise Rejected('Resume import changed')
            return value
        if not self.rows('RELAY_ACK_RECEIPT',sid):
            imported=self.site_import(sid);fence=self.fences[sid]
            value=S.ack(imported['job'],sid,imported['target_mapping_version'],imported['local_document_revision'],fence)
            old=self.rows('SITE_ACK_INPUT',sid)
            if old:
                # Any unknown outcome is read back before the same binding is replayed.
                if sid not in self.send_next:
                    result=self.reconcile(sid)
                    if not self.rows('RELAY_ACK_RECEIPT',sid):self.send_next.add(sid)
                    return result
                self.send_next.discard(sid)
            # Token/generations belong to this attempt; immutable ACK content is stable.
            binding={k:v for k,v in value.items() if k not in ('lease_token','lease_generation','control_generation')}
            self.once('SITE_ACK_INPUT',sid,binding)
            result=self.call('ack',value,'ack:'+sid+':'+str(fence['lease_generation'])+':'+str(fence['control_generation']))
            self.observe(sid,{**result,'cancel_requested':self.rows('RELAY_CONTROL',sid)[-1]['cancelled']})
            self.once('RELAY_ACK_RECEIPT',sid,{'binding':self.ack_binding(sid),'confirmed_by':'SITE_IMMUTABLE_IMPORT'})
            return result
        return self.heartbeat(sid)
    def heartbeat(self,sid):
        if sid not in self.fences:raise Rejected('Fresh same-device resume required')
        request={'job_id':self.record(sid)['job']['job_id'],**self.fences[sid]}
        start=self.clock();wall=self.wall()
        self.leases.pop(sid,None)
        value=self.call('heartbeat',request)
        control=self.observe(sid,value)
        self.fences[sid]['control_generation']=control['control_generation']
        elapsed=self.clock()-start
        if elapsed<0 or abs((self.wall()-wall)-elapsed)>2:raise Rejected('Heartbeat clock discontinuity')
        if elapsed>=15:raise Rejected('Heartbeat response exceeded control freshness')
        if value['lease_generation']!=request['lease_generation']:raise Rejected('Heartbeat requires fresh lease token')
        remaining=V.utc(value['lease_expires_at'])-self.wall()
        if remaining>90 or remaining<=5:raise Rejected('Conservative Site lease clock/expiry hold')
        if value['execution_authority']=='subject_to_existing_local_gates' and not control['cancelled']:
            if not self.rows('RELAY_ACK_RECEIPT',sid):raise Rejected('Heartbeat before durable ACK')
            # No server_time exists. Subtract a local skew reserve and elapsed time.
            self.leases[sid]={'token':digest(control),'deadline':self.clock()+remaining-5,
                              'mono':start,'wall':wall,'heartbeat':start}
        self.commit('SITE_HEARTBEAT',sid,{'lease_generation':control['lease_generation'],
                   'control_generation':control['control_generation'],'cancelled':control['cancelled'],
                   'expires_at':value['lease_expires_at'],'execution_authority':value['execution_authority']})
        return value
    def require(self,sid,*,token=None):
        current=self.leases.get(sid)
        if current and self.clock()-current['heartbeat']>=15:
            self.leases.pop(sid,None);raise Rejected('Current Site control heartbeat required')
        accepted=super().require(sid,token=token)
        # Immutable binding/admission checks themselves consume time. Sample again
        # at consumption; never renew from inside a plan lock or effect claim.
        mono=self.clock();wall=self.wall()
        if (self.leases.get(sid) is not current or not 0<=mono-current['heartbeat']<15
                or mono>=current['deadline'] or mono<current['mono']
                or abs((wall-current['wall'])-(mono-current['mono']))>2):
            self.leases.pop(sid,None);raise Rejected('Site control expired during binding checks')
        return accepted
    def unit(self,sid,client=None):
        """Reserve control headroom for this bounded continuation, never an effect.

        Other registered work, dependency reads and delivery visits consume time
        between units. A heartbeat on a separate scheduler turn cannot reserve
        freshness for the next turn. Refresh here before projection/preparation,
        with no plan lock or transaction, inside the same cumulative deadline.
        Final member/native/effect guards still refuse expired or changed control.
        """
        from .health import budget
        with budget(seconds=10,category='RELAY') as scope:
            self.before_io()
            if sid not in self.reconciled or sid not in self.fences or not self.rows('RELAY_ACK_RECEIPT',sid):
                raise Rejected('Exact reconciled import and current claim required')
            prior=self.rows('RELAY_CONTROL',sid)[-1]
            if prior['cancelled']:raise Rejected('Cancelled Site continuation')
            current=self.leases.get(sid);remaining=max(0,scope.deadline-time.monotonic())
            # Do not spend a nearly expired control window on another complete
            # binding traversal before refreshing. The heartbeat and the strict
            # require below validate authority before any core work. Detect clock
            # discontinuity against the old lease without reviving its timestamps.
            if current and (self.clock()<current['mono'] or abs((self.wall()-current['wall'])-(self.clock()-current['mono']))>2):
                self.leases.pop(sid,None);raise Rejected('Site continuation clock discontinuity')
            if (not current or self.clock()-current['heartbeat']+remaining>=15
                    or self.clock()+remaining>=current['deadline']):
                self.heartbeat(sid)
                if self.rows('RELAY_CONTROL',sid)[-1]!=prior:
                    raise Rejected('Site control changed before continuation')
            scope.poll();self.require(sid)
            current=self.leases[sid]
            # A delayed response may leave too little lease headroom even though
            # it remains momentarily valid. Yield without preparing new effects.
            remaining=max(0,scope.deadline-time.monotonic())
            if (self.clock()-current['heartbeat']+remaining>=15
                    or self.clock()+remaining>=current['deadline']):
                raise Rejected('Site control has insufficient continuation headroom')
            return super().unit(sid,client)
    def enqueue(self,sid,result):
        event=super().enqueue(sid,result)
        if event['type']=='blocked.user':
            details=result.get('details',{})
            kind=details.get('blocker_kind')
            if kind not in ('credential','decision','permission','manual_action'):
                # Existing core blockers carry a concrete decision category.
                category=details.get('category','')
                kind={'CREDENTIAL_REQUIRED':'credential','PERMISSION_REQUIRED':'permission',
                      'MANUAL_ACTION_REQUIRED':'manual_action','HUMAN_DECISION_REQUIRED':'decision'}.get(category)
            if kind is None:raise Rejected('Concrete HUMAN_BLOCKER kind unavailable')
            self.once('SITE_BLOCKER_KIND',event['event_id'],{'blocker_kind':kind})
        return event
    def event_input(self,sid,event):
        old=self.rows('SITE_EVENT_INPUT',event['event_id'])
        if old:return old[0]
        job=self.site_import(sid)['job'];kinds=self.rows('SITE_BLOCKER_KIND',event['event_id'])
        value=S.result_event(job,event,{'lease_token':'UNUSED_UNTIL_SEND','lease_generation':1,'control_generation':0},
                             blocker_kind=kinds[0]['blocker_kind'] if kinds else None)
        immutable={k:v for k,v in value.items() if k not in ('lease_token','lease_generation','control_generation','evidence_only')}
        self.once('SITE_EVENT_INPUT',event['event_id'],immutable);return immutable
    def send_event(self,sid,event):
        if event not in self.rows('RELAY_OUTBOX',sid):raise Rejected('Uncommitted event')
        key=event['event_id'];value=self.event_input(sid,event)
        previous=self.rows('SITE_EVENT_RECEIPT',key)
        if key not in self.send_next:
            receipt=self.call('events/reconcile',{'job_id':value['job_id'],'event_id':key})
            if receipt['found']:
                V.match_event(receipt['event'],value,previous[-1] if previous else None)
                if not previous or previous[-1]!=receipt['event']:self.commit('SITE_EVENT_RECEIPT',key,receipt['event'])
                self.once('RELAY_EVENT_RECEIPT',key,{'event_receipt_id':receipt['event']['event_receipt_id'],'ingestion':'relay_ingested'})
            else:self.send_next.add(key)
            return receipt
        self.send_next.discard(key)
        evidence=False
        try:self.require(sid)
        except Rejected:
            if not self.rows('RELAY_ACK_RECEIPT',sid) or value['type']!='progress':raise Rejected('Unresolved attention requires valid fencing; retain original event')
            if self.rows('RELAY_CANCELLED',sid) and value['core_state'] not in ('CANCELLED','LATE_AFTER_CANCEL','RECONCILIATION_REQUIRED'):raise Rejected('Cancel cannot conceal unresolved result')
            evidence=True
        # Quiet evidence may use the last observed generation without restoring effects.
        control=self.rows('RELAY_CONTROL',sid)[-1]
        fence=self.fences.get(sid,{'lease_token':'NO_LIVE_LEASE',**{k:control[k] for k in ('lease_generation','control_generation')}})
        request={**value,**fence,'evidence_only':evidence}
        result=self.call('events',request,'event:'+key)
        V.match_event(result['event'],value,previous[-1] if previous else None)
        self.commit('SITE_EVENT_RECEIPT',key,result['event'])
        self.once('RELAY_EVENT_RECEIPT',key,{'event_receipt_id':result['event']['event_receipt_id'],'ingestion':'relay_ingested'})
        return result
    def delivery_attempt(self,value):
        """Commit only signed-envelope digest/binding before a single physical send."""
        V.delivery(value,self.config)
        from .relay_transport import delivery, url
        b=value['binding'];key=value['attempt_id']
        if self.config.get('schema')==2:
            from .relay_admission import validate_transport
            _,_,terminal=validate_transport(self.d)
            if terminal and b['kind']!='event':raise Rejected('Terminal scope permits only original result delivery')
        binding={'delivery_id':value['delivery_id'],'attempt_id':key,'binding':b,'expires_at':value['expires_at'],
                 'envelope_sha256':R.sha(R.wire(value,limit=1048576))}
        old=self.rows('SITE_DELIVERY_ATTEMPT',key)
        if old:
            if old!=[binding]:raise Rejected('Signed attempt identity/content changed')
            return self.delivery_report(key)
        # Application event must reference the actual imported job and exact local outbox payload.
        if b['kind']=='event':
            matches=[r['key'] for r in self.d.store.db.execute("SELECT key FROM events WHERE kind='RELAY_IMPORT'") if self.record(r['key'])['job']['job_id']==b['job_id']]
            if len(matches)!=1:raise Rejected('Application callback has no exact imported job')
            sid=matches[0];job=self.site_import(sid)['job']
            if b['plan_id']!=job['plan_id'] or b['origin_binding_id']!=job['origin_binding_id']:raise Rejected('Application origin differs')
            data=R.parse(value['body'].encode())['data']
            events=[e for e in self.rows('RELAY_OUTBOX',sid) if e['return_id']==data['return_id']]
            if len(events)!=1:raise Rejected('Application callback is not a durable local result')
            immutable=self.event_input(sid,events[0]);p={k:v for k,v in immutable.items() if k in S.PAYLOAD|{'blocker_kind','payload_sha256'}}
            if data!=p:raise Rejected('Signed callback content differs from local result')
            receipts=self.rows('SITE_EVENT_RECEIPT',events[0]['event_id'])
            if not receipts or receipts[-1]['event_receipt_id']!=b['event_id']:raise Rejected('Callback event is not the reconciled Site receipt')
        self.once('SITE_DELIVERY_ATTEMPT',key,binding)
        report={'delivery_id':value['delivery_id'],'attempt_id':key}
        from .health import CURRENT
        scope=CURRENT.get();start=self.clock();wall=self.wall()
        remaining=V.utc(value['expires_at'])-wall
        budget=min(10,remaining-.1)
        if scope:budget=min(budget,scope.deadline-time.monotonic()-.1)
        if not 0<remaining<=12 or budget<=0:
            report['error']='expired'
        elif self.transport is None:
            report['error']='invalid_envelope'
        else:
            expected={'device_id':b['agent_id'],'subscription_id':b['subscription_id'],'origin_binding_id':b['origin_binding_id'],
                      'event_id':b['event_id'],'allowed_origins':self.config['callback_origins']}
            normalized={'schema':1,**{k:expected[k] for k in ('device_id','subscription_id','origin_binding_id','event_id')},
                        **{k:value[k] for k in ('delivery_id','attempt_id','kind','url','headers')},'expires_at':int(V.utc(value['expires_at'])),
                        'body_base64':base64.b64encode(value['body'].encode()).decode(),'body_sha256':R.sha(value['body'].encode())}
            try:
                url(value['url'],expected['allowed_origins']);delivery(normalized,expected,now=wall)
            except Rejected:report['error']='invalid_envelope'
            else:
                # This intent is deliberately before any possible physical send.
                self.once('SITE_SEND_INTENT',key,{'attempt_id':key,'envelope_sha256':binding['envelope_sha256']})
                self.before_io()
                try:result=self.transport.send(normalized,expected,deadline=time.monotonic()+budget)
                except (OSError,TimeoutError,Rejected):result={'status':None,'error':'outcome_unknown'}
                self.before_io()
                self.checkpoint('delivery:physical_return')
                if self.clock()<start or abs((self.wall()-wall)-(self.clock()-start))>2 or self.clock()-start>budget:
                    report['error']='outcome_unknown'
                elif result.get('status') is None:
                    report['error']=result.get('error','outcome_unknown')
                    if report['error'] not in S.ERRORS:report['error']='outcome_unknown'
                else:
                    report['status']=result['status']
                    if b['kind']=='verification' and 200<=result['status']<300:
                        try:
                            body=R.parse(result['body'],limit=16384)
                            if set(body)!={'challenge'}:raise Rejected('Exact challenge response required')
                            R.text(body['challenge'],200)
                            if body['challenge']!=R.parse(value['body'].encode())['challenge']:raise Rejected('Verification challenge differs')
                            report['challenge']=body['challenge']
                        except (Rejected,KeyError,TypeError):report={'delivery_id':value['delivery_id'],'attempt_id':key,'error':'invalid_envelope'}
        S.request('deliveries/report',report)
        self.once('SITE_REPORT_INPUT',key,report)
        return {'attempt_id':key,'state':'REPORT_PENDING','execution_authority':False}
    def delivery_report(self,key,*,first=False):
        attempts=self.rows('SITE_DELIVERY_ATTEMPT',key)
        if len(attempts)!=1:raise Rejected('Unknown local delivery attempt')
        attempt=attempts[0];identity={k:attempt[k] for k in ('delivery_id','attempt_id')}
        saved=self.rows('SITE_REPORT_INPUT',key)
        if not saved:
            # A cut before send intent is conservative too; absence never proves no send.
            self.once('SITE_REPORT_INPUT',key,{**identity,'error':'outcome_unknown'})
            saved=self.rows('SITE_REPORT_INPUT',key)
        old=self.rows('SITE_REPORT_RECEIPT',key)
        if key not in self.send_next and not first:
            result=self.call('deliveries/reconcile',identity)
            if result['binding']!=attempt['binding'] or result['expires_at']!=attempt['expires_at']:raise Rejected('Attempt reconcile binding differs')
            receipt=result['report']
            if receipt is None:
                if old:raise Rejected('Durable report disappeared')
                self.send_next.add(key);return result
        else:
            self.send_next.discard(key)
            receipt=self.call('deliveries/report',saved[0],'report:'+key)
        V.report(receipt,saved[0],old[-1] if old else None)
        if not old or old[-1]!=receipt:self.commit('SITE_REPORT_RECEIPT',key,receipt)
        return receipt
    def transport_tick(self):
        from .health import budget
        with budget(seconds=10,category='RELAY'):return self._transport_tick()
    def _transport_tick(self):
        # Query pending work before limiting, so retained historical receipts never
        # hide a newer obligation. The circular cursor needs only one row per read.
        query="SELECT a.key FROM events a WHERE a.kind='SITE_DELIVERY_ATTEMPT' AND NOT EXISTS (SELECT 1 FROM events r WHERE r.kind='SITE_REPORT_RECEIPT' AND r.key=a.key)"
        row=self.d.store.db.execute(query+" AND a.key>? ORDER BY a.key LIMIT 1",(self.report_cursor or '',)).fetchone()
        if row is None:row=self.d.store.db.execute(query+" ORDER BY a.key LIMIT 1").fetchone()
        ordered=[row['key']] if row is not None else []
        # Alternate reconciliation with new claims; a lost report cannot starve verification.
        if ordered and not getattr(self,'delivery_claim_turn',False):
            self.delivery_claim_turn=True;self.report_cursor=ordered[0]
            return self.delivery_report(ordered[0])
        self.delivery_claim_turn=False
        value=self.call('deliveries/claim',{})['delivery']
        if value is not None:
            fresh=not self.rows('SITE_DELIVERY_ATTEMPT',value['attempt_id'])
            result=self.delivery_attempt(value)
            from .health import CURRENT
            scope=CURRENT.get()
            # A fresh known result can report immediately. Claim, physical send,
            # durable input and report share one cumulative 10s Runner budget.
            # If it is exhausted, the retained report reconciles later as evidence.
            if fresh and scope.deadline-time.monotonic()>.2:
                return self.delivery_report(value['attempt_id'],first=True)
            return result
        return None
    def tick(self,client=None):
        from .health import budget
        with budget(seconds=10,category='RELAY'):return self._tick(client)
    def _tick(self,client=None):
        self.due=self.clock()+2
        if self.config.get('schema')==2:
            from .relay_admission import validate_transport
            _,_,terminal=validate_transport(self.d)
            if terminal:
                if self.delivery_turn:
                    self.delivery_turn=False;return self.transport_tick()
                self.delivery_turn=True
                for row in self.d.store.db.execute("SELECT key,data FROM events WHERE kind='RELAY_OUTBOX' ORDER BY seq"):
                    event=R.parse(row['data'].encode())
                    if not self.rows('RELAY_EVENT_RECEIPT',event['event_id']):return self.send_event(row['key'],event)
                return {'state':'TERMINAL_RETURN_OBLIGATIONS','execution_authority':False}
        # Restore any immutable Site import committed before its local projections.
        ids=[r['key'] for r in self.d.store.db.execute("SELECT key FROM events WHERE kind='RELAY_SITE_IMPORT' ORDER BY key LIMIT 101")]
        if len(ids)>100:raise Rejected('Bounded Site inventory exceeded')
        if self.delivery_turn:
            self.delivery_turn=False;return self.transport_tick()
        self.delivery_turn=True
        order=[s for s in ids if self.cursor is None or s>self.cursor]+[s for s in ids if self.cursor is not None and s<=self.cursor]
        # A schema2 worker is admitted to one exact job. Once its immutable
        # import exists, empty polling cannot admit a different job and spends
        # the continuation budget without useful work. Resume still claims a
        # fresh generation in ack(); delivery and local-work turns are unchanged.
        scoped=self.config.get('schema')==2
        if not order or (self.claim_turn and not scoped):
            self.claim_turn=False;return self.accept_claim(self.call('claim',{}))
        self.claim_turn=True;sid=order[0];self.cursor=sid
        # Finish an interrupted import as its own bounded scheduler unit. An
        # already committed envelope is not a reason to repeat import/provider
        # admission and every projection before each continuation, consuming
        # that continuation's cumulative deadline. unit/project/require and the
        # native consumers still freshly validate the exact source and authority.
        if not self.rows('RELAY_IMPORT',sid) or not self.rows('RELAY_ENVELOPE',sid):
            self.import_site_job(self.site_import(sid)['job'])
            return {'imported':sid,'continuation':'IMPORT_RECOVERED'}
        if sid not in self.reconciled or sid not in self.fences or not self.rows('RELAY_ACK_RECEIPT',sid):return self.ack(sid)
        pending=[v for v in self.rows('RELAY_OUTBOX',sid) if not self.rows('RELAY_EVENT_RECEIPT',v['event_id'])]
        if pending:
            # Receipt readback remains available with no execution authority.
            key=pending[0]['event_id']
            if key in self.send_next and pending[0]['type']!='progress':
                try:self.require(sid)
                except Rejected:
                    # Alternate a fresh control read with receipt reconciliation.
                    # A terminal/cancelled heartbeat cannot starve a late receipt.
                    self.send_next.discard(key)
                    if not self.rows('RELAY_CANCELLED',sid):return self.heartbeat(sid)
            return self.send_event(sid,pending[0])
        if self.rows('RELAY_CANCELLED',sid):
            c,e=self.project(sid);coordinator=R.BorrowedCoordinator(self,c.root,client);context=coordinator.failure_context(e)
            state='LATE_AFTER_CANCEL' if context['effects'] else 'CANCELLED'
            result=c.make_return(e,state,'Preserve existing obligations after cancellation.\n',{'category':'RELAY_CONTROL_OR_LEASE_HOLD','context':context})
            self.enqueue(sid,result);return result
        return self.unit(sid,client)
