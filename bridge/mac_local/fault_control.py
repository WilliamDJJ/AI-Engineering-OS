"""One locked control journal; preparation is a pause, never normal shutdown.

No SQLite writes. REQUESTED -> PREPARING -> READY -> SIGNAL_COMMITTED is
linearized with cancellation/expiry under the same flock. Commit is durable
BEFORE the sole signal syscall; any uncertain tail is never resubmitted.
"""
from contextlib import ExitStack, contextmanager, nullcontext
from contextvars import ContextVar
import copy
import os
import select
import signal
import time
import threading
import uuid
from .local import Rejected, canonical_uuid, strict_json, now
from .protocol.rendering import canonical_json_bytes, content_sha256

WINDOW = 15
PRECOMMIT = {'REQUESTED','PREPARING','READY'}
UNRESOLVED = PRECOMMIT | {'SIGNAL_COMMITTED','OUTCOME_UNKNOWN'}
LEGACY = ('fault-stop-request.json','fault-stop-ack.json')

# Seconds, not milliseconds. This exceeds realistic wall/boot clocks while
# keeping WINDOW addition and both elapsed subtractions finite and precise.
MAX_CLOCK_SECONDS = 2**48
STATES = UNRESOLVED | {'CANCELLED','EXPIRED','INVALIDATED','TERMINATED_ABNORMAL'}
COMMITTED = {'SIGNAL_COMMITTED','OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'}
# The direct REQUESTED -> READY form predates the durable PREPARING hold.
# Repeated commitment/result observations do not grant another signal authority.
TRANSITIONS = {
    'REQUESTED': {'PREPARING','READY','CANCELLED','EXPIRED','INVALIDATED'},
    'PREPARING': {'READY','CANCELLED','EXPIRED','INVALIDATED'},
    'READY': {'SIGNAL_COMMITTED','CANCELLED','EXPIRED','INVALIDATED'},
    'SIGNAL_COMMITTED': {'SIGNAL_COMMITTED','OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'},
    'OUTCOME_UNKNOWN': {'OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'},
    'CANCELLED': set(), 'EXPIRED': set(), 'INVALIDATED': set(),
    'TERMINATED_ABNORMAL': set(),
}


def clock_value(value):
    if type(value) not in (int,float) or not 0 <= value <= MAX_CLOCK_SECONDS:
        raise Rejected('Malformed control clock')
    return value


def validate_record(r,rid):
    if not isinstance(r,dict) or r.get('request_id')!=rid or r.get('operation')!='PREPARE_SIGKILL' or not isinstance(r.get('state'),str) or r['state'] not in STATES:
        raise Rejected('Malformed control identity/state')
    for key in ('requested_mono','deadline_mono','requested_wall'):clock_value(r.get(key))
    if r['deadline_mono']-r['requested_mono']!=WINDOW:
        raise Rejected('Malformed control deadline')
    for key in ('signal_committed','signal_syscall_returned'):
        if type(r.get(key)) is not bool:raise Rejected('Malformed control signal flag')
    if type(r.get('hold_committed',False)) is not bool:raise Rejected('Malformed control hold flag')
    if r['signal_syscall_returned'] and not r['signal_committed']:
        raise Rejected('Contradictory control signal')
    if r['signal_committed'] != (r['state'] in {'SIGNAL_COMMITTED','OUTCOME_UNKNOWN','TERMINATED_ABNORMAL'}):
        raise Rejected('Contradictory control commitment')
    history=r.get('history')
    if not isinstance(history,list) or not history:raise Rejected('Malformed control history')
    held=False;committed=False;returned=False;previous=None
    for event in history:
        if not isinstance(event,dict) or not isinstance(event.get('state'),str) or event['state'] not in STATES:
            raise Rejected('Malformed control history')
        clock_value(event.get('mono'))
        if previous is not None and event['state'] not in TRANSITIONS[previous]:
            raise Rejected('Invalid control history transition')
        if previous is None and event['state']!='REQUESTED':
            raise Rejected('Malformed control history prefix')
        previous=event['state']
        if not isinstance(event.get('at'),str) or not 1<=len(event['at'])<=128:
            raise Rejected('Malformed control history time')
        for key in ('hold_committed','signal_committed','syscall_returned','exit_verified','sqlite_transaction'):
            if key in event and type(event[key]) is not bool:raise Rejected('Malformed control history flag')
        if event['state']=='PREPARING' and event.get('hold_committed') is not True:
            raise Rejected('Missing control hold commitment')
        # State records commitment even when legacy entries omit the flag.
        committed=committed or event['state'] in COMMITTED
        if 'signal_committed' in event and event['signal_committed'] != committed:
            raise Rejected('Contradictory historical signal commitment')
        if held and event.get('hold_committed') is False:
            raise Rejected('Lost historical hold commitment')
        held=held or event.get('hold_committed',False)
        if event.get('syscall_returned') is True and not committed:
            raise Rejected('Signal observation before commitment')
        if returned and event.get('syscall_returned') is False:
            raise Rejected('Lost historical signal observation')
        returned=returned or event.get('syscall_returned',False)
        if 'processing_delay_seconds' in event:clock_value(event['processing_delay_seconds'])
        if 'owned_children' in event and (type(event['owned_children']) is not int or event['owned_children']!=0):
            raise Rejected('Malformed control readiness')
        if 'reason' in event and (not isinstance(event['reason'],str) or len(event['reason'])>256):
            raise Rejected('Malformed control history reason')
    if (history[-1]['state']!=r['state'] or committed!=r['signal_committed'] or
        (returned and not r['signal_syscall_returned']) or (held and r.get('hold_committed') is not True)):
        raise Rejected('Contradictory control history/hold')
    target=r.get('target')
    if not isinstance(target,dict) or not isinstance(target.get('domain'),dict):raise Rejected('Malformed control target')
    canonical_uuid(target.get('instance_id'));canonical_uuid(target['domain'].get('domain_id'))
    if type(target['domain'].get('generation')) is not int or target['domain']['generation']<1:
        raise Rejected('Malformed control generation')
    if type(target.get('revision')) is not int or target['revision']<0 or type(target.get('pid')) is not int or target['pid']<=1:
        raise Rejected('Malformed control target revision/process')
    for key in ('process_identity','boot_identity'):
        if not isinstance(target.get(key),str) or not 1<=len(target[key])<=65536:raise Rejected('Malformed control process identity')
    source=target.get('source_sha256')
    if not isinstance(source,str) or len(source)!=64 or any(c not in '0123456789abcdef' for c in source):
        raise Rejected('Malformed control source')


class ControlInterrupt(Rejected):
    pass


def binding(sample):
    value={k:sample[k] for k in ('domain','revision','source_sha256','pid','process_identity','boot_identity')}
    value['instance_id']=canonical_uuid(sample['health']['instance_id'])
    if type(value['pid']) is not int or value['pid']<=1 or not value['process_identity'] or not value['boot_identity']:
        raise Rejected('Complete current process identity required')
    return value


# Only a synchronous, actually held maintenance lock supplies this context.
# It carries no acceptance and is reset before release/transport/wait.
_HELD_CONTROL = ContextVar('mac_bridge_held_fault_control', default=None)

@contextmanager
def owned_control_scope(tree, value, verify):
    verify()
    token=_HELD_CONTROL.set((tree.root,value,verify))
    try:yield
    finally:_HELD_CONTROL.reset(token)

def held_control_value(tree):
    held=_HELD_CONTROL.get()
    if held is None or held[0]!=tree.root:return None
    held[2]()
    value=held[1]
    if not isinstance(value,dict) or value.get('schema')!=1 or not isinstance(value.get('requests'),dict):
        raise Rejected('Malformed held control journal')
    for rid,record in value['requests'].items():validate_record(record,rid)
    return value

_POLL_READ = ContextVar('mac_bridge_control_poll_read', default=None)


class Journal:
    def __init__(self,tree,*,clock=time.monotonic,wall=time.time):
        self.tree,self.clock,self.wall=tree,clock,wall
    @contextmanager
    def locked(self, *, existing=False):
        lock = (self.tree.lock('fault-control.lock', existing=True) if existing
                else self.tree.lock('fault-control.lock'))
        with lock:
            value=(strict_json(self.tree.read('fault-control.json')) if self.tree.path('fault-control.json').exists()
                   else {'schema':1,'legacy':None,'requests':{}})
            if not isinstance(value,dict) or type(value.get('schema')) is not int or value['schema']!=1 or not isinstance(value.get('requests'),dict):raise Rejected('Unknown fault control journal')
            for rid,r in value['requests'].items():
                canonical_uuid(rid)
                validate_record(r,rid)
            yield value
    @contextmanager
    def poll_view(self):
        """Share one actual lock between hold and pending in this synchronous poll."""
        owner = (os.getpid(), threading.get_ident())
        active = True
        value = None
        with ExitStack() as stack:
            def reader():
                nonlocal value
                if not active or (os.getpid(), threading.get_ident()) != owner:
                    raise Rejected('Control poll view expired or changed execution context')
                if value is None:
                    value = stack.enter_context(self.locked())
                return nullcontext(value)
            token = _POLL_READ.set((self, reader))
            try:
                yield
            finally:
                active = False
                _POLL_READ.reset(token)

    def _poll_locked(self):
        view = _POLL_READ.get()
        if view is not None and view[0] is self:
            return view[1]()
        return self.locked()

    def save(self,value):
        for rid,r in value['requests'].items():validate_record(r,rid)
        self.tree.write('fault-control.json',canonical_json_bytes(value),replace=True)
    def transition(self,r,state,**extra):
        stamp={'state':state,'mono':clock_value(self.clock()),'at':now(),**extra}
        r['state']=state;r['history'].append(stamp)
        return r
    def valid(self,r):
        for key in ('requested_mono','requested_wall','deadline_mono'):clock_value(r[key])
        current=clock_value(self.clock());wall=clock_value(self.wall())
        elapsed=current-r['requested_mono'];wall_elapsed=wall-r['requested_wall']
        return (0<=elapsed<WINDOW and clock_value(self.clock())<r['deadline_mono'] and abs(wall_elapsed-elapsed)<=2)
    def expire(self,r):
        if r['state'] in PRECOMMIT and not self.valid(r):self.transition(r,'EXPIRED',signal_committed=False)
    def legacy_hashes(self):
        return {n:content_sha256(self.tree.read(n)) for n in LEGACY if self.tree.path(n).exists()}
    def require_legacy_retired(self):
        hashes=self.legacy_hashes()
        if not hashes:return
        with self.locked() as v:
            if not v['legacy'] or v['legacy']['files']!=hashes:raise Rejected('Explicit stopped legacy-control retirement required')
    def retire_legacy(self,revision,expected=None):
        with self.locked() as v:
            hashes=self.legacy_hashes()
            if expected is not None and hashes!=expected:raise Rejected('Legacy controls differ from exact reviewed transition')
            if v['legacy']:
                if v['legacy']['files']!=hashes:raise Rejected('Legacy evidence changed')
                return v['legacy']
            if any(r['state'] in UNRESOLVED for r in v['requests'].values()):raise Rejected('New control unresolved')
            v['legacy']={'files':hashes,'at':now(),'revision':revision,
                'disposition':'INACTIVE_FROM_THIS_RETIREMENT','historical_cancellation_claim':False}
            self.save(v);return v['legacy']
    @staticmethod
    def same_instance(record, instance):
        return instance is not None and all(record['target'][k] == instance[k] for k in ('domain','instance_id'))

    def hold(self, instance):
        # Terminal signal authority does not erase an interrupted instance's hold.
        with self._poll_locked() as v:
            return next((copy.deepcopy(r) for r in v['requests'].values()
                         if r.get('hold_committed') and self.same_instance(r,instance)),None)

    @contextmanager
    def checked(self):
        from . import maintenance_recovery as R
        hint=(strict_json(self.tree.read('fault-control.json'))
              if self.tree.path('fault-control.json').exists() else {})
        if R.KEY in hint:
            maintenance=R.bound_maintenance(self.tree,hint)
            with maintenance.locked() as (value,objects):
                if R.KEY not in value:raise Rejected('Recovery record disappeared during admission')
                yield value,(maintenance,objects)
        else:
            with self.locked() as value:
                if R.KEY in value:raise Rejected('Recovery appeared during ordinary admission')
                yield value,None

    def check_faults(self, value, instance):
        for r in value['requests'].values():
            if r['state'] in UNRESOLVED or (r.get('hold_committed') and self.same_instance(r,instance)):
                raise Rejected('Fault authority unresolved or this instance held; no new business work')

    def check_dispatch(self, value, instance, *, verified=None, domain=None, observation=None):
        from . import maintenance_recovery as R
        self.check_faults(value,instance)
        R.check_preparation(value)
        if R.KEY in value:
            if verified is None:raise Rejected('Recovery requires original locked validation')
            R.ordinary_locked(self.tree,value,*verified,domain=domain,observation=observation)

    def assert_dispatch_allowed(self, instance=None, *, domain=None):
        from .maintenance_recovery import ordinary_observation
        from .health import budget
        with budget(category='ORDINARY_RECOVERY_VALIDATION'):
            observation=ordinary_observation(self.tree,domain)
            with self.checked() as (value,verified):
                self.check_dispatch(value,instance,verified=verified,domain=domain,observation=observation)

    @contextmanager
    def dispatch(self, instance=None, *, domain=None):
        # Existing mutation serialization; dependency transports never use it.
        from .maintenance_recovery import ordinary_observation
        from .health import budget
        with budget(category='ORDINARY_RECOVERY_DISPATCH'):
            observation=ordinary_observation(self.tree,domain)
            with self.checked() as (value,verified):
                self.check_dispatch(value,instance,verified=verified,domain=domain,observation=observation)
                yield

    def request(self,target,*,request_id=None):
        self.require_legacy_retired();rid=canonical_uuid(request_id or str(uuid.uuid4()))
        with self.locked() as v:
            if rid in v['requests']:raise Rejected('Request ID already consumed; never reactivate')
            # One signal commitment per admitted revision, even after uncertainty.
            for r in v['requests'].values():
                self.expire(r)
                if r['state'] in UNRESOLVED:raise Rejected('Prior control unresolved')
                if r.get('signal_committed') and r['target']['revision']==target['revision']:
                    raise Rejected('This revision already consumed its signal commitment')
            start=clock_value(self.clock());clock_value(start+WINDOW)
            r={'request_id':rid,'operation':'PREPARE_SIGKILL','target':target,
                'requested_at':now(),'requested_mono':start,'requested_wall':clock_value(self.wall()),
                'deadline_mono':start+WINDOW,'signal_committed':False,'signal_syscall_returned':False,
                'exit_type':'NOT_OBSERVED','state':'REQUESTED','history':[]}
            self.transition(r,'REQUESTED');validate_record(r,rid);v['requests'][rid]=r;self.save(v);return copy.deepcopy(r)
    def cancel(self,rid,reason='CONTROLLER_CANCELLED'):
        with self.locked() as v:
            if rid not in v['requests']:return {'state':'NOT_RECORDED','signal_committed':False}
            r=v['requests'][rid];self.expire(r)
            if r['state'] in PRECOMMIT:self.transition(r,'CANCELLED',reason=reason,signal_committed=False)
            self.save(v);return copy.deepcopy(r)
    def inspect(self,rid):
        with self.locked() as v:
            r=v['requests'][rid];prior=r['state'];self.expire(r)
            if r['state']!=prior:self.save(v)
            return copy.deepcopy(r)
    def pending(self,target):
        with self._poll_locked() as v:
            old=canonical_json_bytes(v);chosen=None
            for r in v['requests'].values():
                if r['state'] not in UNRESOLVED:continue
                self.expire(r)
                if r['target']!=target:
                    if r['state'] in PRECOMMIT:self.transition(r,'INVALIDATED',reason='INSTANCE_CHANGED',signal_committed=False)
                    elif r['state'] in {'SIGNAL_COMMITTED','OUTCOME_UNKNOWN'}:
                        # New runner never inherits the authority or dispatches through its unknown tail.
                        chosen=copy.deepcopy(r)
                elif r['state'] in UNRESOLVED:chosen=copy.deepcopy(r)
            if canonical_json_bytes(v)!=old:self.save(v)
            return chosen
    def preparing(self,rid,target):
        with self.locked() as v:
            r=v['requests'][rid];self.expire(r)
            if r['target']==target and r['state']=='REQUESTED':
                r['hold_committed']=True
                self.transition(r,'PREPARING',hold_committed=True)
            # The fsynced PREPARING+hold write is the interruption commitment.
            # Cancellation uses this same lock and never clears hold_committed.
            self.save(v);return copy.deepcopy(r)
    def ready(self,rid,target,*,children,transaction):
        if children or transaction:raise Rejected('Cannot acknowledge an unsafe writer boundary')
        with self.locked() as v:
            r=v['requests'][rid];self.expire(r)
            if r['target']==target and r['state'] in {'REQUESTED','PREPARING'}:
                self.transition(r,'READY',processing_delay_seconds=self.clock()-r['requested_mono'],
                                owned_children=0,sqlite_transaction=False)
            self.save(v);return copy.deepcopy(r)
    def commit(self,rid,target,verify,send):
        with self.locked() as v:
            r=v['requests'][rid];self.expire(r)
            if r['state']!='READY' or r['target']!=target:
                self.save(v);raise Rejected('No current unexpired prepared authority')
            verify()  # exact live PID/start/instance and registered exit watch
            self.expire(r)
            if r['state']!='READY':self.save(v);raise Rejected('Preparation expired during verification')
            r['signal_committed']=True;self.transition(r,'SIGNAL_COMMITTED')
            self.save(v)  # durable ordering point; failed/uncertain write NEVER signals
            try:
                send(target['pid'])
            except BaseException:
                self.transition(r,'OUTCOME_UNKNOWN',reason='SIGNAL_CALL_UNCONFIRMED');self.save(v);raise
            r['signal_syscall_returned']=True;self.transition(r,'SIGNAL_COMMITTED',syscall_returned=True)
            self.save(v);return copy.deepcopy(r)
    def result(self,rid,exit_record):
        with self.locked() as v:
            r=v['requests'][rid]
            if not r['signal_committed']:raise Rejected('No signal commitment to reconcile')
            if r['state'] not in {'SIGNAL_COMMITTED','OUTCOME_UNKNOWN'}:return copy.deepcopy(r)
            r['exit_type']=exit_record['exit_type'];r['exit_evidence']=exit_record
            passed=exit_record['exit_type']=='SIGKILL' and r['signal_syscall_returned']
            self.transition(r,'TERMINATED_ABNORMAL' if passed else 'OUTCOME_UNKNOWN',exit_verified=passed)
            self.save(v);return copy.deepcopy(r)


class ExitWatch:
    """Darwin EVFILT_PROC NOTE_EXITSTATUS (SDK sys/event.h); no inferred exit."""
    def __init__(self,pid):
        self.pid=pid;self.queue=select.kqueue();self.event=None
        try:
            event=select.kevent(pid,filter=select.KQ_FILTER_PROC,flags=select.KQ_EV_ADD|select.KQ_EV_ENABLE,
                               fflags=select.KQ_NOTE_EXIT|0x04000000)
            self.queue.control([event],0,0)
        except BaseException:self.queue.close();raise
    def poll(self,timeout=0):
        if self.event is None:
            events=self.queue.control(None,1,timeout)
            if events:self.event=events[0]
        if self.event is None:return None
        e=self.event
        if e.ident!=self.pid or e.flags&select.KQ_EV_ERROR or not e.fflags&select.KQ_NOTE_EXIT:
            return {'exit_type':'UNCONFIRMED'}
        # NOTE_EXITSTATUS absent is not an exit-code-zero result.
        if not e.fflags&0x04000000:return {'exit_type':'UNCONFIRMED'}
        status=e.data
        kind=('SIGKILL' if os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL else
              'OTHER_SIGNAL' if os.WIFSIGNALED(status) else 'NORMAL_EXIT' if os.WIFEXITED(status) else 'UNCONFIRMED')
        return {'exit_type':kind,'wait_status':status,'pid':self.pid,'mechanism':'DARWIN_KQUEUE_NOTE_EXITSTATUS','at':now()}
    def close(self):self.queue.close()


def drive(journal,target,verify,watch,send,*,sleep=time.sleep):
    """Controller transaction; caller owns the existing service-control lock."""
    rid=str(uuid.uuid4())
    def acquire(call, deadline):
        # Only retry failure to acquire the journal lock, never an uncertain
        # transition/effect. Contention consumes the existing deadline.
        while True:
            try:return call()
            except Rejected as error:
                if not isinstance(error.__cause__,BlockingIOError) or journal.clock()>=deadline:raise
                sleep(.01)
    deadline=journal.clock()+WINDOW
    try:
        request=acquire(lambda:journal.request(target,request_id=rid),deadline)
        deadline=request['deadline_mono']
        while True:
            r=acquire(lambda:journal.inspect(rid),deadline)
            if r['state']=='READY':break
            if r['state'] not in PRECOMMIT:raise Rejected('Fault preparation cancelled/expired; no signal')
            verify()
            if watch.poll() is not None:raise Rejected('Target exited before commitment; no replacement signal')
            sleep(.05)
        def current():
            verify()
            if watch.poll() is not None:raise Rejected('Target exited before commitment')
        acquire(lambda:journal.commit(rid,target,current,send),deadline)
        result=watch.poll(10) or {'exit_type':'UNCONFIRMED','mechanism':'NO_EXIT_EVENT_WITHIN_10_SECONDS'}
        record=acquire(lambda:journal.result(rid,result),journal.clock()+1)
        if record['state']!='TERMINATED_ABNORMAL':raise Rejected('Actual SIGKILL termination unconfirmed; no reinjection')
        return {'request_id':rid,'signal_sent':'KILL','pid':target['pid'],'actual_exit':result,
                'target':target,'recovery':'REQUIRES_NEW_INSTANCE_AND_FRESH_NATIVE_WINDOWS'}
    except BaseException:
        # A busy cancellation cannot extend authority: the persisted lease
        # still expires and any preparation obligation remains.
        acquire(lambda:journal.cancel(rid),journal.clock()+1)
        raise
    finally:watch.close()
